use std::collections::{BTreeMap, BTreeSet};

use crate::paths::{
    canonical_file_identity_with_volume_map, canonicalize_path_for_identity,
    normalize_path_identity_with_volume_map, registry_path_identity, registry_scope_identity,
    relative_path_identity_pre_normalized, snapshot_volume_device_map, strip_registry_root,
};
use crate::processes::ProcessInstanceTable;
use crate::time::{capture_system_time_epoch_nanoseconds, normalized_capture_system_time};
use crate::types::{
    CAPTURE_PROCESS_INCLUDE_METADATA_KEY, CaptureEvent, CaptureOperation,
    CaptureProcessInclusionReport, CaptureProcessScopeReport, CaptureRecordConversion,
    CaptureRecordConversionOptions, CaptureRecordExclusions, CaptureRecordScope,
    CapturedChangeRecord, CapturedTarget, KERNEL_FILE_PROVIDER, KERNEL_REGISTRY_PROVIDER,
};

type DeleteObservationKey = (
    String,
    String,
    Option<u32>,
    Option<u32>,
    Option<String>,
    Option<String>,
);

struct CaptureRecordExtraction {
    records: Vec<CapturedChangeRecord>,
    unresolved_registry_mutation_events: usize,
    unresolved_file_mutation_events: usize,
}

pub fn captured_change_records(
    events: &[CaptureEvent],
    scope: &CaptureRecordScope,
) -> Vec<CapturedChangeRecord> {
    captured_change_records_with_options(events, scope, &CaptureRecordConversionOptions::default())
        .records
}

pub fn captured_change_records_with_exclusions(
    events: &[CaptureEvent],
    scope: &CaptureRecordScope,
    exclusions: &CaptureRecordExclusions,
) -> Vec<CapturedChangeRecord> {
    captured_change_records_with_options(
        events,
        scope,
        &CaptureRecordConversionOptions {
            exclusions: exclusions.clone(),
            process_scope: None,
            volume_device_map: None,
            include_post_install_processes: false,
            process_options: Default::default(),
        },
    )
    .records
}

pub fn captured_change_records_with_options(
    events: &[CaptureEvent],
    scope: &CaptureRecordScope,
    options: &CaptureRecordConversionOptions,
) -> CaptureRecordConversion {
    let volume_map = options
        .volume_device_map
        .clone()
        .unwrap_or_else(snapshot_volume_device_map);
    let process_instances = ProcessInstanceTable::from_events_with_volume_map(events, &volume_map);
    let extraction = captured_change_records_with_process_instances(
        events,
        scope,
        &process_instances,
        &volume_map,
    );
    let unresolved_registry_mutation_events = extraction.unresolved_registry_mutation_events;
    let unresolved_file_mutation_events = extraction.unresolved_file_mutation_events;
    let records = extraction.records;
    let input_records = records.len();
    let exclusions = &options.exclusions;
    let file_roots = exclusions
        .file_roots
        .iter()
        .map(|root| monitor_path_identity(root, &volume_map))
        .collect::<BTreeSet<_>>();
    let registry_roots = exclusions
        .registry_roots
        .iter()
        .map(|root| registry_scope_identity(root))
        .collect::<BTreeSet<_>>();
    let process_image_paths = exclusions
        .process_image_paths
        .iter()
        .map(|path| monitor_path_identity(path, &volume_map))
        .collect::<BTreeSet<_>>();
    let process_image_names = exclusions
        .process_image_names
        .iter()
        .map(|name| name.trim().to_ascii_lowercase())
        .filter(|name| !name.is_empty())
        .collect::<BTreeSet<_>>();
    let include_image_paths = options
        .process_options
        .include_image_paths
        .iter()
        .map(|path| monitor_path_identity(path, &volume_map))
        .collect::<BTreeSet<_>>();
    let included_process_roots = process_instances
        .process_instance_indices_matching_image_paths(&include_image_paths, &volume_map);
    let mut process_inclusions =
        (!include_image_paths.is_empty()).then(|| CaptureProcessInclusionReport {
            configured_image_paths: include_image_paths.len(),
            matched_process_instances: included_process_roots.len(),
            ..CaptureProcessInclusionReport::default()
        });
    let records = records
        .into_iter()
        .filter(|record| {
            !target_is_excluded(record, &file_roots, &registry_roots, &volume_map)
                && !process_instances.is_excluded_process(
                    &record.attribution,
                    &process_image_paths,
                    &process_image_names,
                    &volume_map,
                )
        })
        .collect::<Vec<_>>();
    let exclusion_filtered_records = input_records - records.len();

    let Some(process_scope) = options.process_scope else {
        if let Some(report) = &mut process_inclusions {
            report.matching_records = records
                .iter()
                .filter(|record| {
                    process_instances.is_in_any_process_root(
                        &record.attribution,
                        &included_process_roots,
                        true,
                    )
                })
                .count();
        }
        return CaptureRecordConversion {
            records,
            input_records,
            exclusion_filtered_records,
            process_scope_excluded_records: 0,
            unresolved_registry_mutation_events,
            unresolved_file_mutation_events,
            process_scope: None,
            process_inclusions,
        };
    };
    let (resolution, root_instance_index, observed_root_instances) =
        process_instances.root_instance_resolution(process_scope.root_process_id);
    let scoped_file_root_identity = if options.include_post_install_processes {
        scope
            .file_root
            .as_ref()
            .map(|root| monitor_path_identity(root, &volume_map))
    } else {
        None
    };
    let before_process_scope = records.len();
    let mut inclusion_matching_records = 0usize;
    let mut inclusion_additional_records = 0usize;
    let records = match root_instance_index {
        Some(root_instance_index) => {
            // First-launch inference for broad captures: an installer often
            // exits before the installed application starts, so that first
            // application is not in the installer process tree. Without an
            // explicit install-location root, the conservative boundary is
            // exact executable identity written by the installer tree itself.
            // Merely being under a broadly written directory is not enough;
            // unrelated system activity must stay excluded.
            let installer_written_image_identities = if options.include_post_install_processes {
                records
                    .iter()
                    .filter(|record| {
                        matches!(
                            record.operation,
                            CaptureOperation::Create | CaptureOperation::Modify
                        ) && process_instances.is_in_process_scope(
                            &record.attribution,
                            root_instance_index,
                            process_scope.include_descendants,
                        )
                    })
                    .filter_map(|record| match &record.target {
                        CapturedTarget::File {
                            normalized_path, ..
                        } if normalized_path.ends_with(".exe") => Some(
                            canonical_file_identity_with_volume_map(normalized_path, &volume_map),
                        ),
                        _ => None,
                    })
                    .collect::<BTreeSet<_>>()
            } else {
                BTreeSet::new()
            };
            let mut scoped_records = Vec::new();
            for mut record in records {
                let in_installer_process_scope = process_instances.is_in_process_scope(
                    &record.attribution,
                    root_instance_index,
                    process_scope.include_descendants,
                );
                let in_post_install_file_scope =
                    scoped_file_root_identity
                        .as_deref()
                        .is_some_and(|file_root_identity| {
                            process_instances.attributed_image_is_within_root(
                                &record.attribution,
                                file_root_identity,
                                &volume_map,
                            )
                        });
                let in_installer_written_post_install =
                    process_instances.attribution_started_after_instance_end(
                        &record.attribution,
                        root_instance_index,
                    ) && process_instances
                        .attributed_image_identity(&record.attribution, &volume_map)
                        .is_some_and(|image_identity| {
                            installer_written_image_identities.contains(&image_identity)
                        });
                let in_configured_process = !included_process_roots.is_empty()
                    && process_instances.is_in_any_process_root(
                        &record.attribution,
                        &included_process_roots,
                        process_scope.include_descendants,
                    );
                let installer_evidence_admission = in_installer_process_scope
                    || in_post_install_file_scope
                    || in_installer_written_post_install;
                if in_configured_process {
                    inclusion_matching_records += 1;
                    if !installer_evidence_admission {
                        inclusion_additional_records += 1;
                        record.metadata.insert(
                            CAPTURE_PROCESS_INCLUDE_METADATA_KEY.to_string(),
                            "exact-image-path".to_string(),
                        );
                    }
                }
                if installer_evidence_admission || in_configured_process {
                    scoped_records.push(record);
                }
            }
            scoped_records
        }
        None => Vec::new(),
    };
    if root_instance_index.is_some()
        && let Some(report) = &mut process_inclusions
    {
        report.matching_records = inclusion_matching_records;
        report.additional_scoped_records = inclusion_additional_records;
    }
    CaptureRecordConversion {
        process_scope_excluded_records: before_process_scope - records.len(),
        records,
        input_records,
        exclusion_filtered_records,
        unresolved_registry_mutation_events,
        unresolved_file_mutation_events,
        process_scope: Some(CaptureProcessScopeReport {
            root_process_id: process_scope.root_process_id,
            include_descendants: process_scope.include_descendants,
            resolution,
            observed_root_instances,
        }),
        process_inclusions,
    }
}

fn monitor_path_identity(path: &std::path::Path, volume_map: &BTreeMap<String, String>) -> String {
    normalize_path_identity_with_volume_map(
        &canonicalize_path_for_identity(path).display().to_string(),
        volume_map,
    )
}

fn target_is_excluded(
    record: &CapturedChangeRecord,
    file_roots: &BTreeSet<String>,
    registry_roots: &BTreeSet<String>,
    volume_map: &BTreeMap<String, String>,
) -> bool {
    let _ = volume_map;
    let file_identity_is_excluded = |identity: &str| {
        file_roots
            .iter()
            .any(|root| relative_path_identity_pre_normalized(identity, root).is_some())
    };
    let registry_identity_is_excluded = |identity: &str| {
        registry_roots
            .iter()
            .any(|root| strip_registry_root(identity, root).is_some())
    };
    if record
        .source_normalized_path
        .as_deref()
        .is_some_and(file_identity_is_excluded)
    {
        return true;
    }
    match &record.target {
        CapturedTarget::File {
            normalized_path, ..
        } => file_identity_is_excluded(normalized_path),
        CapturedTarget::RegistryKey {
            normalized_key_path,
            ..
        }
        | CapturedTarget::RegistryValue {
            normalized_key_path,
            ..
        } => registry_identity_is_excluded(normalized_key_path),
    }
}

fn captured_change_records_with_process_instances(
    events: &[CaptureEvent],
    scope: &CaptureRecordScope,
    process_instances: &ProcessInstanceTable,
    volume_map: &BTreeMap<String, String>,
) -> CaptureRecordExtraction {
    let file_root_identity = scope.file_root.as_ref().map(|root| {
        normalize_path_identity_with_volume_map(
            &canonicalize_path_for_identity(root).display().to_string(),
            volume_map,
        )
    });
    let registry_root_identity = scope.registry_root.as_deref().map(registry_scope_identity);
    let mut records = Vec::new();
    let mut unresolved_registry_mutation_events = 0usize;
    let mut unresolved_file_mutation_events = 0usize;
    let mut names_by_file_key: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut names_by_file_object = BTreeMap::new();
    let mut registry_key_paths: BTreeMap<String, String> = BTreeMap::new();
    let mut registry_open_handles: BTreeMap<String, usize> = BTreeMap::new();
    let mut created_registry_key_paths: BTreeSet<String> = BTreeSet::new();
    let mut written_registry_values: BTreeSet<(String, String)> = BTreeSet::new();
    let mut delete_observations: BTreeMap<DeleteObservationKey, u64> = BTreeMap::new();
    let mut canonical_identity_cache: BTreeMap<String, String> = BTreeMap::new();

    for (event_index, event) in events.iter().enumerate() {
        if event.provider == KERNEL_FILE_PROVIDER {
            let correlated_name =
                correlated_kernel_file_name(event, &names_by_file_object, &names_by_file_key);
            let rename_source = if event.task == "RenamePath" {
                correlated_name.clone()
            } else {
                None
            };
            if let (Some(file_object), Some(file_name)) = (&event.file_object, &event.file_name) {
                names_by_file_object.insert(file_object.clone(), file_name.clone());
            }
            if let (Some(file_key), Some(file_name)) = (&event.file_key, &event.file_name) {
                if matches!(
                    event.task.as_str(),
                    "NameDelete" | "Delete" | "DeleteFile" | "DeletePath"
                ) {
                    if let Some(names) = names_by_file_key.get_mut(file_key) {
                        names.remove(file_name);
                        if names.is_empty() {
                            names_by_file_key.remove(file_key);
                        }
                    }
                } else {
                    names_by_file_key
                        .entry(file_key.clone())
                        .or_default()
                        .insert(file_name.clone());
                }
            }

            let Some(operation) = file_operation(event) else {
                continue;
            };
            let write_name = (event.task == "Write" && event.file_name.is_none())
                .then_some(correlated_name)
                .flatten();
            let Some(file_name) = event.file_name.as_deref().or(write_name.as_deref()) else {
                unresolved_file_mutation_events += 1;
                continue;
            };
            let normalized_path = cached_canonical_file_identity(
                file_name,
                volume_map,
                &mut canonical_identity_cache,
            );
            if normalized_path.starts_with("\\device\\") || normalized_path.starts_with("device\\")
            {
                unresolved_file_mutation_events += 1;
            }
            if operation == CaptureOperation::Delete
                && let (Some(epoch), Some(object_or_key)) = (
                    event
                        .system_time
                        .as_deref()
                        .and_then(capture_system_time_epoch_nanoseconds),
                    event.file_object.clone().or_else(|| event.file_key.clone()),
                )
            {
                // Network redirectors can emit both legacy and extended
                // delete-disposition events for one logical delete. They share
                // object identity, path, thread, and near-identical timestamps;
                // collapsing those facets is not write consolidation. Distinct
                // objects or later operations remain separate records.
                let key = (
                    normalized_path.clone(),
                    event.task.clone(),
                    event.process_id,
                    event.thread_id,
                    Some(object_or_key),
                    event.file_key.clone(),
                );
                if delete_observations
                    .get(&key)
                    .is_some_and(|previous| epoch.abs_diff(*previous) <= 1_000_000)
                {
                    continue;
                }
                delete_observations.insert(key, epoch);
            }
            let scoped_relative_path = match &file_root_identity {
                Some(root_identity) => {
                    let Some(relative) =
                        relative_path_identity_pre_normalized(&normalized_path, root_identity)
                    else {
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
                source_normalized_path: rename_source.as_deref().map(|path| {
                    cached_canonical_file_identity(path, volume_map, &mut canonical_identity_cache)
                }),
                attribution: process_instances.attribution(event),
                metadata: BTreeMap::new(),
            });
        } else if event.provider == KERNEL_REGISTRY_PROVIDER {
            if event.status != Some(0) {
                continue;
            }
            match event.event_id {
                1 | 2 => note_registry_key_open(
                    event,
                    &mut registry_key_paths,
                    &mut registry_open_handles,
                ),
                13 => {
                    note_registry_key_close(
                        event,
                        &mut registry_key_paths,
                        &mut registry_open_handles,
                    );
                    continue;
                }
                _ => {}
            }
            if event.event_id == 3 && registry_event_key_path(event, &registry_key_paths).is_none()
            {
                created_registry_key_paths.clear();
            }
            let Some((operation, key_path, value_name)) =
                registry_mutation(event, &registry_key_paths)
            else {
                if registry_mutation_needs_key_identity(event) {
                    unresolved_registry_mutation_events += 1;
                }
                continue;
            };
            let normalized_key_path = registry_path_identity(&key_path);
            let mut operation = operation;
            if value_name.is_none() {
                match operation {
                    CaptureOperation::Create => {
                        created_registry_key_paths.insert(normalized_key_path.clone());
                    }
                    CaptureOperation::Delete => {
                        remove_created_registry_subtree(
                            &mut created_registry_key_paths,
                            &normalized_key_path,
                        );
                        remove_written_registry_value_subtree(
                            &mut written_registry_values,
                            &normalized_key_path,
                        );
                    }
                    _ => {}
                }
            } else if let Some(value_name) = &value_name {
                let value_identity = (normalized_key_path.clone(), value_name.to_lowercase());
                if operation == CaptureOperation::Modify
                    && registry_key_has_created_ancestor(
                        &normalized_key_path,
                        &created_registry_key_paths,
                    )
                    && !written_registry_values.contains(&value_identity)
                {
                    operation = CaptureOperation::Create;
                }
                match operation {
                    CaptureOperation::Create | CaptureOperation::Modify => {
                        written_registry_values.insert(value_identity);
                    }
                    CaptureOperation::Delete => {
                        written_registry_values.remove(&value_identity);
                    }
                    _ => {}
                }
            }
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
    CaptureRecordExtraction {
        records,
        unresolved_registry_mutation_events,
        unresolved_file_mutation_events,
    }
}

fn registry_mutation_needs_key_identity(event: &CaptureEvent) -> bool {
    match event.event_id {
        1 => event.disposition == Some(1),
        3 | 5 | 6 => true,
        _ => false,
    }
}

fn correlated_kernel_file_name(
    event: &CaptureEvent,
    names_by_file_object: &BTreeMap<String, String>,
    names_by_file_key: &BTreeMap<String, BTreeSet<String>>,
) -> Option<String> {
    event
        .file_key
        .as_deref()
        .and_then(|file_key| names_by_file_key.get(file_key))
        .filter(|names| names.len() == 1)
        .and_then(|names| names.iter().next())
        .or_else(|| {
            event
                .file_object
                .as_deref()
                .and_then(|file_object| names_by_file_object.get(file_object))
        })
        .cloned()
}

fn file_operation(event: &CaptureEvent) -> Option<CaptureOperation> {
    match (event.event_id, event.task.as_str()) {
        (_, "Rename") | (_, "RenamePath") => Some(CaptureOperation::Rename),
        (_, "SetLinkPath") => Some(CaptureOperation::Create),
        (_, "Delete") | (_, "DeleteFile") | (_, "DeletePath") => Some(CaptureOperation::Delete),
        (30, _) => Some(CaptureOperation::Create),
        (16, _) | (17, _) => Some(CaptureOperation::Modify),
        _ => None,
    }
}

fn cached_canonical_file_identity(
    path: &str,
    volume_map: &BTreeMap<String, String>,
    cache: &mut BTreeMap<String, String>,
) -> String {
    if let Some(identity) = cache.get(path) {
        return identity.clone();
    }
    let identity = canonical_file_identity_with_volume_map(path, volume_map);
    cache.insert(path.to_string(), identity.clone());
    identity
}

fn remove_created_registry_subtree(
    created_registry_key_paths: &mut BTreeSet<String>,
    key_path: &str,
) {
    created_registry_key_paths.remove(key_path);
    let prefix = format!("{key_path}\\");
    let matched = created_registry_key_paths
        .range(prefix.clone()..)
        .take_while(|candidate| candidate.starts_with(&prefix))
        .cloned()
        .collect::<Vec<_>>();
    for candidate in matched {
        created_registry_key_paths.remove(&candidate);
    }
}

fn remove_written_registry_value_subtree(
    written_registry_values: &mut BTreeSet<(String, String)>,
    key_path: &str,
) {
    let exact = written_registry_values
        .range((key_path.to_string(), String::new())..)
        .take_while(|(key, _)| key == key_path)
        .cloned()
        .collect::<Vec<_>>();
    for entry in exact {
        written_registry_values.remove(&entry);
    }
    let prefix = format!("{key_path}\\");
    let descendants = written_registry_values
        .range((prefix.clone(), String::new())..)
        .take_while(|(key, _)| key.starts_with(&prefix))
        .cloned()
        .collect::<Vec<_>>();
    for entry in descendants {
        written_registry_values.remove(&entry);
    }
}

/// True when `key_path` is a created key or a descendant of one. Walking the
/// path's ancestor chain is O(depth log n) instead of scanning every created
/// key per registry value event.
fn registry_key_has_created_ancestor(
    key_path: &str,
    created_registry_key_paths: &BTreeSet<String>,
) -> bool {
    if created_registry_key_paths.contains(key_path) {
        return true;
    }
    let mut cursor = key_path;
    while let Some(index) = cursor.rfind('\\') {
        cursor = &cursor[..index];
        if created_registry_key_paths.contains(cursor) {
            return true;
        }
    }
    false
}

fn registry_mutation(
    event: &CaptureEvent,
    registry_key_paths: &BTreeMap<String, String>,
) -> Option<(CaptureOperation, String, Option<String>)> {
    match event.event_id {
        1 => {
            if event.disposition != Some(1) {
                return None;
            }
            registry_opened_key_path(event, registry_key_paths)
                .map(|path| (CaptureOperation::Create, path, None))
        }
        3 => registry_event_key_path(event, registry_key_paths)
            .map(|key| (CaptureOperation::Delete, key, None)),
        5 => registry_value_parts(event, registry_key_paths)
            .map(|(key, value)| (CaptureOperation::Modify, key, Some(value))),
        6 => registry_value_parts(event, registry_key_paths)
            .map(|(key, value)| (CaptureOperation::Delete, key, Some(value))),
        _ => None,
    }
}

fn note_registry_key_open(
    event: &CaptureEvent,
    registry_key_paths: &mut BTreeMap<String, String>,
    registry_open_handles: &mut BTreeMap<String, usize>,
) {
    let Some(key_object) = registry_object_identity(event.key_object.as_deref()) else {
        return;
    };
    *registry_open_handles.entry(key_object.clone()).or_insert(0) += 1;
    if let Some(path) = registry_opened_key_path(event, registry_key_paths) {
        registry_key_paths.insert(key_object, registry_path_identity(&path));
    }
}

fn note_registry_key_close(
    event: &CaptureEvent,
    registry_key_paths: &mut BTreeMap<String, String>,
    registry_open_handles: &mut BTreeMap<String, usize>,
) {
    let Some(key_object) = registry_object_identity(event.key_object.as_deref()) else {
        return;
    };
    let Some(open_count) = registry_open_handles.get_mut(&key_object) else {
        return;
    };
    *open_count = open_count.saturating_sub(1);
    if *open_count == 0 {
        registry_open_handles.remove(&key_object);
        registry_key_paths.remove(&key_object);
    }
}

fn registry_object_identity(value: Option<&str>) -> Option<String> {
    let value = value?.trim().to_ascii_lowercase();
    (!value.is_empty() && value != "0x0" && value != "0").then_some(value)
}

fn registry_opened_key_path(
    event: &CaptureEvent,
    registry_key_paths: &BTreeMap<String, String>,
) -> Option<String> {
    let relative = event.relative_name.as_deref()?.trim();
    if relative.is_empty() {
        return None;
    }
    if relative.to_lowercase().starts_with("\\registry\\") {
        return Some(relative.to_string());
    }
    if let Some(base) = event
        .base_name
        .as_deref()
        .map(str::trim)
        .filter(|base| !base.is_empty())
    {
        return Some(combine_registry_path(base, relative));
    }
    let base_object = registry_object_identity(event.base_object.as_deref())?;
    let base = registry_key_paths.get(&base_object)?;
    Some(combine_registry_path(base, relative))
}

fn combine_registry_path(base: &str, relative: &str) -> String {
    format!(
        "{}\\{}",
        base.trim_end_matches('\\'),
        relative.trim_start_matches('\\')
    )
}

fn registry_event_key_path(
    event: &CaptureEvent,
    registry_key_paths: &BTreeMap<String, String>,
) -> Option<String> {
    event
        .key_name
        .as_deref()
        .map(str::trim)
        .filter(|key| !key.is_empty())
        .map(str::to_string)
        .or_else(|| {
            registry_object_identity(event.key_object.as_deref())
                .and_then(|key_object| registry_key_paths.get(&key_object).cloned())
        })
}

fn registry_value_parts(
    event: &CaptureEvent,
    registry_key_paths: &BTreeMap<String, String>,
) -> Option<(String, String)> {
    let key = registry_event_key_path(event, registry_key_paths)?;
    let value = event.value_name.as_deref().unwrap_or("").trim();
    let value = if value.is_empty() { "(Default)" } else { value };
    Some((key.trim_end_matches('\\').to_string(), value.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{CaptureInstanceCorrelation, KERNEL_PROCESS_PROVIDER};
    use crate::{CaptureProcessRootResolution, CaptureRecordProcessScope};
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

    #[cfg(windows)]
    #[test]
    fn short_scope_root_matches_long_capture_path_identity() {
        let short_temp = std::env::temp_dir();
        let long_temp = std::fs::canonicalize(&short_temp).unwrap();
        let long_temp_text = long_temp.display().to_string();
        let long_temp_text = long_temp_text
            .strip_prefix("\\\\?\\")
            .unwrap_or(&long_temp_text)
            .to_string();
        let missing_root_name = format!("wc-short-root-{}", std::process::id());
        let capture_file = format!(
            "{}\\{}\\capture-long-file.txt",
            long_temp_text, missing_root_name
        );
        let events = vec![CaptureEvent {
            provider: KERNEL_FILE_PROVIDER.into(),
            event_id: 30,
            task: "Create".into(),
            file_name: Some(capture_file),
            ..CaptureEvent::default()
        }];
        let records = captured_change_records(
            &events,
            &CaptureRecordScope {
                file_root: Some(short_temp.join(&missing_root_name)),
                registry_root: None,
            },
        );
        assert_eq!(records.len(), 1);
        assert_eq!(
            records[0].target,
            CapturedTarget::File {
                normalized_path: format!(
                    "{}\\{}\\capture-long-file.txt",
                    long_temp_text.to_ascii_lowercase(),
                    missing_root_name
                ),
                scoped_relative_path: Some("capture-long-file.txt".into()),
            }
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
    fn duplicate_delete_facets_share_object_identity_but_distinct_deletes_do_not() {
        let delete = |object: &str, time: &str| CaptureEvent {
            provider: KERNEL_FILE_PROVIDER.into(),
            event_id: 26,
            system_time: Some(time.into()),
            process_id: Some(42),
            thread_id: Some(100),
            task: "DeletePath".into(),
            file_name: Some(r"\\localhost\c$\fixture\removed.txt".into()),
            file_object: Some(object.into()),
            file_key: Some("key".into()),
            ..CaptureEvent::default()
        };
        let duplicate_facets = captured_change_records(
            &[
                delete("object", "2026-12-13T20:30:25.0000000Z"),
                delete("object", "2026-12-13T20:30:25.0000100Z"),
            ],
            &CaptureRecordScope::default(),
        );
        assert_eq!(duplicate_facets.len(), 1);
        assert_eq!(duplicate_facets[0].operation, CaptureOperation::Delete);

        let distinct_objects = captured_change_records(
            &[
                delete("object-a", "2026-12-13T20:30:25.0000000Z"),
                delete("object-b", "2026-12-13T20:30:25.0000100Z"),
            ],
            &CaptureRecordScope::default(),
        );
        assert_eq!(distinct_objects.len(), 2);
    }

    #[test]
    fn pathless_write_prefers_unique_file_key_over_reused_file_object() {
        let events = vec![
            CaptureEvent {
                provider: KERNEL_FILE_PROVIDER.into(),
                event_id: 12,
                task: "Create".into(),
                file_name: Some(r"C:\Fixture\stale-object.txt".into()),
                file_object: Some("obj".into()),
                ..CaptureEvent::default()
            },
            CaptureEvent {
                provider: KERNEL_FILE_PROVIDER.into(),
                event_id: 10,
                task: "NameCreate".into(),
                file_name: Some(r"C:\Fixture\stable-key.txt".into()),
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
        assert_eq!(
            records[0].target,
            CapturedTarget::File {
                normalized_path: r"c:\fixture\stable-key.txt".into(),
                scoped_relative_path: None,
            }
        );
    }

    #[test]
    fn file_key_name_delete_allows_post_rename_write_identity() {
        let events = vec![
            CaptureEvent {
                provider: KERNEL_FILE_PROVIDER.into(),
                event_id: 10,
                task: "NameCreate".into(),
                file_name: Some(r"C:\Fixture\Before.txt".into()),
                file_key: Some("key".into()),
                ..CaptureEvent::default()
            },
            CaptureEvent {
                provider: KERNEL_FILE_PROVIDER.into(),
                event_id: 11,
                task: "NameDelete".into(),
                file_name: Some(r"C:\Fixture\Before.txt".into()),
                file_key: Some("key".into()),
                ..CaptureEvent::default()
            },
            CaptureEvent {
                provider: KERNEL_FILE_PROVIDER.into(),
                event_id: 10,
                task: "NameCreate".into(),
                file_name: Some(r"C:\Fixture\after.txt".into()),
                file_key: Some("key".into()),
                ..CaptureEvent::default()
            },
            CaptureEvent {
                provider: KERNEL_FILE_PROVIDER.into(),
                event_id: 16,
                task: "Write".into(),
                file_key: Some("key".into()),
                ..CaptureEvent::default()
            },
        ];
        let records = captured_change_records(&events, &CaptureRecordScope::default());
        assert_eq!(records.len(), 1);
        assert_eq!(
            records[0].target,
            CapturedTarget::File {
                normalized_path: r"c:\fixture\after.txt".into(),
                scoped_relative_path: None,
            }
        );
    }

    #[test]
    fn pathless_write_falls_back_to_file_object_when_file_key_is_ambiguous() {
        let events = vec![
            CaptureEvent {
                provider: KERNEL_FILE_PROVIDER.into(),
                event_id: 10,
                task: "NameCreate".into(),
                file_name: Some(r"C:\Fixture\hardlink-a.txt".into()),
                file_key: Some("key".into()),
                ..CaptureEvent::default()
            },
            CaptureEvent {
                provider: KERNEL_FILE_PROVIDER.into(),
                event_id: 10,
                task: "NameCreate".into(),
                file_name: Some(r"C:\Fixture\hardlink-b.txt".into()),
                file_key: Some("key".into()),
                ..CaptureEvent::default()
            },
            CaptureEvent {
                provider: KERNEL_FILE_PROVIDER.into(),
                event_id: 12,
                task: "Create".into(),
                file_name: Some(r"C:\Fixture\hardlink-a.txt".into()),
                file_object: Some("obj".into()),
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
        assert_eq!(
            records[0].target,
            CapturedTarget::File {
                normalized_path: r"c:\fixture\hardlink-a.txt".into(),
                scoped_relative_path: None,
            }
        );
    }

    #[test]
    fn hardlink_lifecycle_uses_handle_identity_until_link_delete() {
        let source = r"C:\Fixture\hardlink-source.txt";
        let link = r"C:\Fixture\hardlink-link.txt";
        let event = |event_id: u32,
                     task: &str,
                     file_name: Option<&str>,
                     file_key: Option<&str>,
                     file_object: Option<&str>| CaptureEvent {
            provider: KERNEL_FILE_PROVIDER.into(),
            event_id,
            task: task.into(),
            file_name: file_name.map(str::to_string),
            file_key: file_key.map(str::to_string),
            file_object: file_object.map(str::to_string),
            ..CaptureEvent::default()
        };
        let events = vec![
            event(10, "NameCreate", Some(source), Some("key"), None),
            event(12, "Create", Some(source), None, Some("source-object")),
            event(
                28,
                "SetLinkPath",
                Some(link),
                Some("key"),
                Some("source-object"),
            ),
            event(12, "Create", Some(link), None, Some("link-object")),
            event(16, "Write", None, Some("key"), Some("link-object")),
            event(
                26,
                "DeletePath",
                Some(link),
                Some("key"),
                Some("link-object"),
            ),
            event(
                12,
                "Create",
                Some(source),
                None,
                Some("source-again-object"),
            ),
            event(16, "Write", None, Some("key"), Some("source-again-object")),
        ];
        let records = captured_change_records(&events, &CaptureRecordScope::default());
        assert_eq!(records.len(), 4);
        assert_eq!(records[0].operation, CaptureOperation::Create);
        assert_eq!(
            records[0].target,
            CapturedTarget::File {
                normalized_path: r"c:\fixture\hardlink-link.txt".into(),
                scoped_relative_path: None,
            }
        );
        assert_eq!(records[1].operation, CaptureOperation::Modify);
        assert_eq!(
            records[1].target,
            CapturedTarget::File {
                normalized_path: r"c:\fixture\hardlink-link.txt".into(),
                scoped_relative_path: None,
            }
        );
        assert_eq!(records[2].operation, CaptureOperation::Delete);
        assert_eq!(records[3].operation, CaptureOperation::Modify);
        assert_eq!(
            records[3].target,
            CapturedTarget::File {
                normalized_path: r"c:\fixture\hardlink-source.txt".into(),
                scoped_relative_path: None,
            }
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

    #[test]
    fn registry_value_paths_are_correlated_through_open_key_objects() {
        let events = vec![
            registry_open("root-object", None, r"\REGISTRY\USER\S-1-5-21-100", 0),
            registry_open("software-object", Some("root-object"), "Software", 0),
            registry_open("fixture-object", Some("software-object"), "FxTracedApp", 0),
            CaptureEvent {
                provider: KERNEL_REGISTRY_PROVIDER.into(),
                event_id: 5,
                status: Some(0),
                key_object: Some("0xfffffixture-object".into()),
                key_name: Some(String::new()),
                value_name: Some("InstallDir".into()),
                ..CaptureEvent::default()
            },
        ];
        let records = captured_change_records(
            &events,
            &CaptureRecordScope {
                file_root: None,
                registry_root: Some(r"hkusers\s-1-5-21-100\software\fxtracedapp".into()),
            },
        );
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].operation, CaptureOperation::Modify);
        assert_eq!(
            records[0].target,
            CapturedTarget::RegistryValue {
                normalized_key_path: r"hkusers\s-1-5-21-100\software\fxtracedapp".into(),
                value_name: "InstallDir".into(),
                scoped_relative_path: Some(String::new()),
            }
        );
    }

    #[test]
    fn closed_registry_key_objects_do_not_leave_stale_path_identity() {
        let open = registry_open(
            "fixture-object",
            None,
            r"\REGISTRY\USER\S-1-5-21-100\Software\FxTracedApp",
            0,
        );
        let close = CaptureEvent {
            event_id: 13,
            key_object: open.key_object.clone(),
            base_object: None,
            base_name: None,
            relative_name: None,
            ..open.clone()
        };
        let set_value = CaptureEvent {
            provider: KERNEL_REGISTRY_PROVIDER.into(),
            event_id: 5,
            status: Some(0),
            key_object: open.key_object.clone(),
            value_name: Some("InstallDir".into()),
            ..CaptureEvent::default()
        };
        let records =
            captured_change_records(&[open, close, set_value], &CaptureRecordScope::default());
        assert!(records.is_empty());
    }

    #[test]
    fn unresolved_registry_mutations_are_counted_without_fabricating_records() {
        let unresolved_set_value = CaptureEvent {
            provider: KERNEL_REGISTRY_PROVIDER.into(),
            event_id: 5,
            status: Some(0),
            key_object: Some("0xffffpreopened-object".into()),
            key_name: Some(String::new()),
            value_name: Some("PreOpenedValue".into()),
            ..CaptureEvent::default()
        };
        let failed_unresolved_delete = CaptureEvent {
            event_id: 6,
            status: Some(0xC0000022),
            ..unresolved_set_value.clone()
        };
        let conversion = captured_change_records_with_options(
            &[unresolved_set_value, failed_unresolved_delete],
            &CaptureRecordScope::default(),
            &CaptureRecordConversionOptions::default(),
        );
        assert!(conversion.records.is_empty());
        assert_eq!(conversion.unresolved_registry_mutation_events, 1);
    }

    #[test]
    fn unresolved_file_mutations_are_counted_without_fabricating_records() {
        let pathless_write = CaptureEvent {
            provider: KERNEL_FILE_PROVIDER.into(),
            event_id: 16,
            task: "Write".into(),
            file_object: Some("0xffffnever-opened".into()),
            ..CaptureEvent::default()
        };
        let unmapped_device_write = CaptureEvent {
            file_name: Some(r"\Device\HarddiskVolume99\Fixture\unmapped.txt".into()),
            ..pathless_write.clone()
        };
        let resolved_write = CaptureEvent {
            file_name: Some(r"C:\Fixture\resolved.txt".into()),
            ..pathless_write.clone()
        };
        let conversion = captured_change_records_with_options(
            &[pathless_write, unmapped_device_write, resolved_write],
            &CaptureRecordScope::default(),
            &CaptureRecordConversionOptions::default(),
        );
        assert_eq!(conversion.records.len(), 2);
        assert_eq!(conversion.unresolved_file_mutation_events, 2);
    }

    #[test]
    fn capture_time_volume_snapshot_resolves_device_paths_after_detachment() {
        let root = tempfile::tempdir().expect("tempdir");
        let mount_identity = root
            .path()
            .display()
            .to_string()
            .trim_end_matches('\\')
            .to_ascii_lowercase();
        let file_name = r"\Device\HarddiskVolume999\fixture.txt".to_string();
        let mut volume_device_map = BTreeMap::new();
        volume_device_map.insert(r"\device\harddiskvolume999".to_string(), mount_identity);
        let write = CaptureEvent {
            provider: KERNEL_FILE_PROVIDER.into(),
            event_id: 16,
            task: "Write".into(),
            file_name: Some(file_name),
            ..CaptureEvent::default()
        };
        let conversion = captured_change_records_with_options(
            &[write],
            &CaptureRecordScope {
                file_root: Some(root.path().to_path_buf()),
                registry_root: None,
            },
            &CaptureRecordConversionOptions {
                volume_device_map: Some(volume_device_map),
                ..CaptureRecordConversionOptions::default()
            },
        );
        assert_eq!(conversion.records.len(), 1);
        assert_eq!(conversion.unresolved_file_mutation_events, 0);
        let CapturedTarget::File {
            normalized_path,
            scoped_relative_path,
        } = &conversion.records[0].target
        else {
            panic!("expected file target");
        };
        assert!(!normalized_path.starts_with("device\\"));
        assert!(!normalized_path.starts_with("\\device\\"));
        assert!(normalized_path.ends_with("fixture.txt"));
        assert_eq!(scoped_relative_path.as_deref(), Some("fixture.txt"));
    }

    #[test]
    fn values_under_captured_new_keys_are_create_records() {
        let create_key = CaptureEvent {
            provider: KERNEL_REGISTRY_PROVIDER.into(),
            event_id: 1,
            status: Some(0),
            disposition: Some(1),
            key_object: Some("0xfffffixture-object".into()),
            base_object: Some("0x0".into()),
            base_name: Some(String::new()),
            relative_name: Some(r"\REGISTRY\USER\S-1-5-21-100\Software\FxTracedApp".into()),
            ..CaptureEvent::default()
        };
        let set_value = CaptureEvent {
            provider: KERNEL_REGISTRY_PROVIDER.into(),
            event_id: 5,
            status: Some(0),
            key_object: Some("0xfffffixture-object".into()),
            key_name: Some(String::new()),
            value_name: Some("InstallDir".into()),
            ..CaptureEvent::default()
        };
        let records =
            captured_change_records(&[create_key, set_value], &CaptureRecordScope::default());
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].operation, CaptureOperation::Create);
        assert!(matches!(
            records[0].target,
            CapturedTarget::RegistryKey { .. }
        ));
        assert_eq!(records[1].operation, CaptureOperation::Create);
        assert!(matches!(
            records[1].target,
            CapturedTarget::RegistryValue { .. }
        ));
    }

    #[test]
    fn repeated_value_writes_under_captured_new_keys_become_modify_records() {
        let create_key = CaptureEvent {
            provider: KERNEL_REGISTRY_PROVIDER.into(),
            event_id: 1,
            status: Some(0),
            disposition: Some(1),
            key_object: Some("0xfffffixture-object".into()),
            base_object: Some("0x0".into()),
            base_name: Some(String::new()),
            relative_name: Some(r"\REGISTRY\USER\S-1-5-21-100\Software\FxTracedApp".into()),
            ..CaptureEvent::default()
        };
        let set_value = CaptureEvent {
            provider: KERNEL_REGISTRY_PROVIDER.into(),
            event_id: 5,
            status: Some(0),
            key_object: Some("0xfffffixture-object".into()),
            key_name: Some(String::new()),
            value_name: Some("InstallDir".into()),
            ..CaptureEvent::default()
        };
        let records = captured_change_records(
            &[create_key, set_value.clone(), set_value],
            &CaptureRecordScope::default(),
        );
        assert_eq!(records.len(), 3);
        assert_eq!(records[1].operation, CaptureOperation::Create);
        assert_eq!(records[2].operation, CaptureOperation::Modify);
    }

    #[test]
    fn deleted_created_keys_do_not_infer_later_value_creation() {
        let create_key = CaptureEvent {
            provider: KERNEL_REGISTRY_PROVIDER.into(),
            event_id: 1,
            status: Some(0),
            disposition: Some(1),
            key_object: Some("0xfffffixture-object".into()),
            relative_name: Some(r"\REGISTRY\USER\S-1-5-21-100\Software\FxTracedApp".into()),
            ..CaptureEvent::default()
        };
        let delete_key = CaptureEvent {
            provider: KERNEL_REGISTRY_PROVIDER.into(),
            event_id: 3,
            status: Some(0),
            key_object: Some("0xfffffixture-object".into()),
            ..CaptureEvent::default()
        };
        let set_value = CaptureEvent {
            provider: KERNEL_REGISTRY_PROVIDER.into(),
            event_id: 5,
            status: Some(0),
            key_object: Some("0xfffffixture-object".into()),
            value_name: Some("InstallDir".into()),
            ..CaptureEvent::default()
        };
        let records = captured_change_records(
            &[create_key, delete_key, set_value],
            &CaptureRecordScope::default(),
        );
        assert_eq!(records.len(), 3);
        assert_eq!(records[2].operation, CaptureOperation::Modify);
    }

    #[test]
    fn unresolved_delete_keys_invalidate_value_creation_inference() {
        let create_key = CaptureEvent {
            provider: KERNEL_REGISTRY_PROVIDER.into(),
            event_id: 1,
            status: Some(0),
            disposition: Some(1),
            key_object: Some("0xfffffixture-object".into()),
            relative_name: Some(r"\REGISTRY\USER\S-1-5-21-100\Software\FxTracedApp".into()),
            ..CaptureEvent::default()
        };
        let unresolved_delete = CaptureEvent {
            provider: KERNEL_REGISTRY_PROVIDER.into(),
            event_id: 3,
            status: Some(0),
            key_object: Some("0xffffunknown-object".into()),
            ..CaptureEvent::default()
        };
        let set_value = CaptureEvent {
            provider: KERNEL_REGISTRY_PROVIDER.into(),
            event_id: 5,
            status: Some(0),
            key_object: Some("0xfffffixture-object".into()),
            value_name: Some("InstallDir".into()),
            ..CaptureEvent::default()
        };
        let records = captured_change_records(
            &[create_key, unresolved_delete, set_value],
            &CaptureRecordScope::default(),
        );
        assert_eq!(records.len(), 2);
        assert_eq!(records[1].operation, CaptureOperation::Modify);
    }

    #[test]
    fn opened_existing_keys_do_not_infer_value_creation() {
        let open_existing_as_create = CaptureEvent {
            provider: KERNEL_REGISTRY_PROVIDER.into(),
            event_id: 1,
            status: Some(0),
            disposition: Some(2),
            key_object: Some("0xfffffixture-object".into()),
            relative_name: Some(r"\REGISTRY\USER\S-1-5-21-100\Software\FxTracedApp".into()),
            ..CaptureEvent::default()
        };
        let set_value = CaptureEvent {
            provider: KERNEL_REGISTRY_PROVIDER.into(),
            event_id: 5,
            status: Some(0),
            key_object: Some("0xfffffixture-object".into()),
            value_name: Some("InstallDir".into()),
            ..CaptureEvent::default()
        };
        let records = captured_change_records(
            &[open_existing_as_create, set_value],
            &CaptureRecordScope::default(),
        );
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].operation, CaptureOperation::Modify);
    }

    #[test]
    fn created_key_ancestor_matching_uses_registry_path_boundaries() {
        let created = BTreeSet::from([r"hkusers\s-1\software\fixture".to_string()]);
        assert!(registry_key_has_created_ancestor(
            r"hkusers\s-1\software\fixture\child",
            &created
        ));
        assert!(!registry_key_has_created_ancestor(
            r"hkusers\s-1\software\fixture2\child",
            &created
        ));
    }

    #[test]
    fn file_and_registry_exclusions_use_identity_boundaries() {
        let events = vec![
            CaptureEvent {
                provider: KERNEL_FILE_PROVIDER.into(),
                event_id: 30,
                task: "Create".into(),
                file_name: Some(r"C:\Fixture\Excluded\file.txt".into()),
                ..CaptureEvent::default()
            },
            CaptureEvent {
                provider: KERNEL_FILE_PROVIDER.into(),
                event_id: 30,
                task: "Create".into(),
                file_name: Some(r"C:\Fixture\Included\file.txt".into()),
                ..CaptureEvent::default()
            },
            CaptureEvent {
                provider: KERNEL_FILE_PROVIDER.into(),
                event_id: 30,
                task: "Create".into(),
                file_name: Some(r"C:\Fixture\ExcludedSibling\file.txt".into()),
                ..CaptureEvent::default()
            },
            CaptureEvent {
                provider: KERNEL_REGISTRY_PROVIDER.into(),
                event_id: 5,
                status: Some(0),
                key_name: Some(r"\Registry\Machine\Software\Excluded\Child".into()),
                value_name: Some("Value".into()),
                ..CaptureEvent::default()
            },
            CaptureEvent {
                provider: KERNEL_REGISTRY_PROVIDER.into(),
                event_id: 5,
                status: Some(0),
                key_name: Some(r"\Registry\Machine\Software\Included".into()),
                value_name: Some("Value".into()),
                ..CaptureEvent::default()
            },
        ];
        let records = captured_change_records_with_exclusions(
            &events,
            &CaptureRecordScope::default(),
            &CaptureRecordExclusions {
                file_roots: vec![PathBuf::from(r"C:\Fixture\Excluded")],
                registry_roots: vec![r"hklm\software\excluded".into()],
                ..CaptureRecordExclusions::default()
            },
        );
        let file_paths = records
            .iter()
            .filter_map(|record| match &record.target {
                CapturedTarget::File {
                    normalized_path, ..
                } => Some(normalized_path.as_str()),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(
            file_paths,
            vec![
                r"c:\fixture\included\file.txt",
                r"c:\fixture\excludedsibling\file.txt"
            ]
        );
        let registry_paths = records
            .iter()
            .filter_map(|record| match &record.target {
                CapturedTarget::RegistryValue {
                    normalized_key_path,
                    ..
                } => Some(normalized_key_path.as_str()),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(registry_paths, vec![r"hklm\software\included"]);
    }

    fn process_scope_fixture_events() -> Vec<CaptureEvent> {
        vec![
            detailed_process_start(
                42,
                9,
                7,
                1,
                r"C:\Fixture\installer.exe",
                "2026-12-13T20:30:20.1+00:00",
            ),
            detailed_process_start(
                43,
                10,
                42,
                9,
                r"C:\Fixture\child.exe",
                "2026-12-13T20:30:21.1+00:00",
            ),
            detailed_process_start(
                44,
                11,
                7,
                1,
                r"C:\Fixture\unrelated.exe",
                "2026-12-13T20:30:22.1+00:00",
            ),
            scoped_file_event(42, "2026-12-13T20:30:23Z", r"C:\Fixture\root.txt"),
            scoped_file_event(43, "2026-12-13T20:30:24Z", r"C:\Fixture\child.txt"),
            scoped_file_event(44, "2026-12-13T20:30:25Z", r"C:\Fixture\unrelated.txt"),
            scoped_file_event(45, "2026-12-13T20:30:26Z", r"C:\Fixture\no-start.txt"),
        ]
    }

    fn scoped_file_event(process_id: u32, system_time: &str, file_name: &str) -> CaptureEvent {
        CaptureEvent {
            provider: KERNEL_FILE_PROVIDER.into(),
            event_id: 30,
            system_time: Some(system_time.into()),
            process_id: Some(process_id),
            task: "Create".into(),
            file_name: Some(file_name.into()),
            ..CaptureEvent::default()
        }
    }

    fn scoped_file_paths(conversion: &CaptureRecordConversion) -> Vec<String> {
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

    #[test]
    fn process_tree_scope_includes_root_and_unambiguous_descendants_only() {
        let conversion = captured_change_records_with_options(
            &process_scope_fixture_events(),
            &CaptureRecordScope::default(),
            &CaptureRecordConversionOptions {
                process_scope: Some(CaptureRecordProcessScope {
                    root_process_id: 42,
                    include_descendants: true,
                }),
                ..CaptureRecordConversionOptions::default()
            },
        );
        assert_eq!(
            scoped_file_paths(&conversion),
            vec![r"c:\fixture\root.txt", r"c:\fixture\child.txt"]
        );
        assert_eq!(conversion.input_records, 4);
        assert_eq!(conversion.exclusion_filtered_records, 0);
        assert_eq!(conversion.process_scope_excluded_records, 2);
        let report = conversion.process_scope.unwrap();
        assert_eq!(report.resolution, CaptureProcessRootResolution::Resolved);
        assert_eq!(report.observed_root_instances, 1);
    }

    #[test]
    fn process_only_scope_excludes_even_unambiguous_descendants() {
        let conversion = captured_change_records_with_options(
            &process_scope_fixture_events(),
            &CaptureRecordScope::default(),
            &CaptureRecordConversionOptions {
                process_scope: Some(CaptureRecordProcessScope {
                    root_process_id: 42,
                    include_descendants: false,
                }),
                ..CaptureRecordConversionOptions::default()
            },
        );
        assert_eq!(scoped_file_paths(&conversion), vec![r"c:\fixture\root.txt"]);
        assert_eq!(conversion.process_scope_excluded_records, 3);
    }

    #[test]
    fn process_scope_fails_closed_without_unique_root_instance() {
        let no_start = vec![scoped_file_event(
            42,
            "2026-12-13T20:30:23Z",
            r"C:\Fixture\root.txt",
        )];
        let conversion = captured_change_records_with_options(
            &no_start,
            &CaptureRecordScope::default(),
            &CaptureRecordConversionOptions {
                process_scope: Some(CaptureRecordProcessScope {
                    root_process_id: 42,
                    include_descendants: true,
                }),
                ..CaptureRecordConversionOptions::default()
            },
        );
        assert!(conversion.records.is_empty());
        assert_eq!(conversion.process_scope_excluded_records, 1);
        let report = conversion.process_scope.unwrap();
        assert_eq!(
            report.resolution,
            CaptureProcessRootResolution::NoObservedStart
        );
        assert_eq!(report.observed_root_instances, 0);

        let ambiguous = vec![
            detailed_process_start(
                42,
                9,
                7,
                1,
                r"C:\Fixture\first.exe",
                "2026-12-13T20:30:20.1+00:00",
            ),
            detailed_process_start(
                42,
                10,
                7,
                1,
                r"C:\Fixture\second.exe",
                "2026-12-13T20:30:21.1+00:00",
            ),
            scoped_file_event(42, "2026-12-13T20:30:22Z", r"C:\Fixture\root.txt"),
        ];
        let conversion = captured_change_records_with_options(
            &ambiguous,
            &CaptureRecordScope::default(),
            &CaptureRecordConversionOptions {
                process_scope: Some(CaptureRecordProcessScope {
                    root_process_id: 42,
                    include_descendants: true,
                }),
                ..CaptureRecordConversionOptions::default()
            },
        );
        assert!(conversion.records.is_empty());
        assert_eq!(conversion.process_scope_excluded_records, 1);
        let report = conversion.process_scope.unwrap();
        assert_eq!(
            report.resolution,
            CaptureProcessRootResolution::AmbiguousProcessInstances
        );
        assert_eq!(report.observed_root_instances, 2);
    }

    #[test]
    fn process_tree_scope_excludes_descendant_evidence_outside_root_tree() {
        let events = vec![
            detailed_process_start(
                42,
                9,
                7,
                1,
                r"C:\Fixture\installer.exe",
                "2026-12-13T20:30:20.1+00:00",
            ),
            detailed_process_start(
                43,
                10,
                99,
                100,
                r"C:\Fixture\other-child.exe",
                "2026-12-13T20:30:21.1+00:00",
            ),
            scoped_file_event(43, "2026-12-13T20:30:24Z", r"C:\Fixture\child.txt"),
        ];
        let conversion = captured_change_records_with_options(
            &events,
            &CaptureRecordScope::default(),
            &CaptureRecordConversionOptions {
                process_scope: Some(CaptureRecordProcessScope {
                    root_process_id: 42,
                    include_descendants: true,
                }),
                ..CaptureRecordConversionOptions::default()
            },
        );
        assert!(conversion.records.is_empty());
        assert_eq!(conversion.process_scope_excluded_records, 1);
    }

    fn tokened_process_start(
        process_id: u32,
        sequence_number: u64,
        parent_process_id: u32,
        parent_sequence_number: u64,
        image_name: &str,
        time: &str,
        token_evidence: (u32, bool),
    ) -> CaptureEvent {
        CaptureEvent {
            process_token_elevation_type: Some(token_evidence.0),
            process_token_is_elevated: Some(token_evidence.1),
            ..detailed_process_start(
                process_id,
                sequence_number,
                parent_process_id,
                parent_sequence_number,
                image_name,
                time,
            )
        }
    }

    #[test]
    fn token_privilege_mismatch_breaks_process_tree_and_exclusion_inheritance() {
        let events = |child_elevation_type, child_is_elevated| {
            vec![
                tokened_process_start(
                    42,
                    9,
                    7,
                    1,
                    r"C:\Windows\System32\cmd.exe",
                    "2026-12-13T20:30:20.1+00:00",
                    (1, false),
                ),
                tokened_process_start(
                    43,
                    10,
                    42,
                    9,
                    r"C:\Fixture\app.exe",
                    "2026-12-13T20:30:21.1+00:00",
                    (child_elevation_type, child_is_elevated),
                ),
                scoped_file_event(43, "2026-12-13T20:30:24Z", r"C:\Fixture\child.txt"),
            ]
        };
        for events in [events(3, true), events(1, true)] {
            let conversion = captured_change_records_with_options(
                &events,
                &CaptureRecordScope::default(),
                &CaptureRecordConversionOptions {
                    process_scope: Some(CaptureRecordProcessScope {
                        root_process_id: 42,
                        include_descendants: true,
                    }),
                    ..CaptureRecordConversionOptions::default()
                },
            );
            assert!(conversion.records.is_empty());
            assert_eq!(
                captured_change_records_with_exclusions(
                    &events,
                    &CaptureRecordScope::default(),
                    &CaptureRecordExclusions {
                        process_image_names: vec!["cmd.exe".into()],
                        ..CaptureRecordExclusions::default()
                    },
                )
                .len(),
                1
            );
        }

        let matching = events(1, false);
        let conversion = captured_change_records_with_options(
            &matching,
            &CaptureRecordScope::default(),
            &CaptureRecordConversionOptions {
                process_scope: Some(CaptureRecordProcessScope {
                    root_process_id: 42,
                    include_descendants: true,
                }),
                ..CaptureRecordConversionOptions::default()
            },
        );
        assert_eq!(conversion.records.len(), 1);
        let evidence = conversion.records[0]
            .attribution
            .process_instance
            .as_ref()
            .unwrap();
        assert_eq!(evidence.process_token_elevation_type, Some(1));
        assert_eq!(evidence.process_token_is_elevated, Some(false));
        assert!(
            captured_change_records_with_exclusions(
                &matching,
                &CaptureRecordScope::default(),
                &CaptureRecordExclusions {
                    process_image_names: vec!["cmd.exe".into()],
                    ..CaptureRecordExclusions::default()
                },
            )
            .is_empty()
        );
    }

    #[test]
    fn token_incompatible_exact_parent_sequence_is_not_bypassed_by_pid_reuse() {
        let events = |child_parent_sequence| {
            vec![
                tokened_process_start(
                    1,
                    1,
                    0,
                    0,
                    r"C:\Fixture\installer.exe",
                    "2026-12-13T20:30:20.1+00:00",
                    (3, true),
                ),
                tokened_process_start(
                    42,
                    8,
                    1,
                    1,
                    r"C:\Fixture\helper.exe",
                    "2026-12-13T20:30:21.1+00:00",
                    (3, true),
                ),
                tokened_process_start(
                    42,
                    9,
                    1,
                    1,
                    r"C:\Fixture\helper.exe",
                    "2026-12-13T20:30:22.1+00:00",
                    (1, false),
                ),
                tokened_process_start(
                    43,
                    10,
                    42,
                    child_parent_sequence,
                    r"C:\Fixture\app.exe",
                    "2026-12-13T20:30:23.1+00:00",
                    (3, true),
                ),
                scoped_file_event(43, "2026-12-13T20:30:24Z", r"C:\Fixture\child.txt"),
            ]
        };
        let mismatched = events(9);
        let conversion = captured_change_records_with_options(
            &mismatched,
            &CaptureRecordScope::default(),
            &CaptureRecordConversionOptions {
                process_scope: Some(CaptureRecordProcessScope {
                    root_process_id: 1,
                    include_descendants: true,
                }),
                ..CaptureRecordConversionOptions::default()
            },
        );
        assert!(
            conversion.records.is_empty(),
            "a token-incompatible exact parent sequence must not be bypassed through a compatible reused-PID lifetime"
        );

        let control = events(8);
        let conversion = captured_change_records_with_options(
            &control,
            &CaptureRecordScope::default(),
            &CaptureRecordConversionOptions {
                process_scope: Some(CaptureRecordProcessScope {
                    root_process_id: 1,
                    include_descendants: true,
                }),
                ..CaptureRecordConversionOptions::default()
            },
        );
        assert_eq!(conversion.records.len(), 1);
    }

    #[test]
    fn process_exclusion_includes_unambiguous_descendant_processes() {
        let events = vec![
            detailed_process_start(
                42,
                9,
                7,
                1,
                r"C:\Windows\System32\cmd.exe",
                "2026-12-13T20:30:20.1+00:00",
            ),
            detailed_process_start(
                43,
                10,
                42,
                9,
                r"C:\Fixture\app.exe",
                "2026-12-13T20:30:21.1+00:00",
            ),
            CaptureEvent {
                provider: KERNEL_FILE_PROVIDER.into(),
                event_id: 30,
                system_time: Some("2026-12-13T20:30:25Z".into()),
                process_id: Some(43),
                task: "Create".into(),
                file_name: Some(r"C:\Fixture\child-output.txt".into()),
                ..CaptureEvent::default()
            },
        ];
        assert!(
            captured_change_records_with_exclusions(
                &events,
                &CaptureRecordScope::default(),
                &CaptureRecordExclusions {
                    process_image_names: vec!["cmd.exe".into()],
                    ..CaptureRecordExclusions::default()
                },
            )
            .is_empty()
        );
        assert!(
            captured_change_records_with_exclusions(
                &events,
                &CaptureRecordScope::default(),
                &CaptureRecordExclusions {
                    process_image_paths: vec![PathBuf::from(r"C:\Windows\System32\cmd.exe")],
                    ..CaptureRecordExclusions::default()
                },
            )
            .is_empty()
        );
        assert_eq!(
            captured_change_records_with_exclusions(
                &events,
                &CaptureRecordScope::default(),
                &CaptureRecordExclusions {
                    process_image_names: vec!["other.exe".into()],
                    ..CaptureRecordExclusions::default()
                },
            )
            .len(),
            1
        );
    }

    #[test]
    fn process_exclusion_conservatively_retains_unattributed_records() {
        let events = vec![CaptureEvent {
            provider: KERNEL_FILE_PROVIDER.into(),
            event_id: 30,
            process_id: Some(43),
            task: "Create".into(),
            file_name: Some(r"C:\Fixture\child-output.txt".into()),
            ..CaptureEvent::default()
        }];
        let records = captured_change_records_with_exclusions(
            &events,
            &CaptureRecordScope::default(),
            &CaptureRecordExclusions {
                process_image_names: vec!["cmd.exe".into()],
                ..CaptureRecordExclusions::default()
            },
        );
        assert_eq!(records.len(), 1);
    }

    #[test]
    fn post_install_scope_can_include_processes_by_image_root_without_opening_the_tree() {
        let events = vec![
            detailed_process_start(
                42,
                9,
                7,
                1,
                r"C:\Fixture\installer.exe",
                "2026-12-13T20:30:20.1+00:00",
            ),
            detailed_process_start(
                50,
                20,
                7,
                1,
                r"C:\Apps\app.exe",
                "2026-12-13T20:30:21.1+00:00",
            ),
            detailed_process_start(
                51,
                21,
                7,
                1,
                r"C:\Windows\System32\cmd.exe",
                "2026-12-13T20:30:22.1+00:00",
            ),
            scoped_file_event(42, "2026-12-13T20:30:23Z", r"C:\Apps\installed.txt"),
            scoped_file_event(50, "2026-12-13T20:30:24Z", r"C:\Apps\first-run.txt"),
            scoped_file_event(51, "2026-12-13T20:30:25Z", r"C:\Apps\system-write.txt"),
        ];
        let conversion = captured_change_records_with_options(
            &events,
            &CaptureRecordScope {
                file_root: Some(std::path::PathBuf::from(r"C:\Apps")),
                registry_root: None,
            },
            &CaptureRecordConversionOptions {
                process_scope: Some(CaptureRecordProcessScope {
                    root_process_id: 42,
                    include_descendants: true,
                }),
                include_post_install_processes: true,
                ..CaptureRecordConversionOptions::default()
            },
        );
        assert_eq!(
            scoped_file_paths(&conversion),
            vec![r"c:\apps\installed.txt", r"c:\apps\first-run.txt"]
        );
        assert_eq!(conversion.process_scope_excluded_records, 1);
    }

    #[test]
    fn broad_post_install_scope_includes_only_exact_installer_written_image_identity() {
        let events = vec![
            detailed_process_start(
                42,
                9,
                7,
                1,
                r"C:\Fixture\installer.exe",
                "2026-12-13T20:30:20.1+00:00",
            ),
            detailed_process_start(
                50,
                20,
                7,
                1,
                r"C:\Apps\app.exe",
                "2026-12-13T20:30:21.1+00:00",
            ),
            detailed_process_start(
                51,
                21,
                7,
                1,
                r"C:\Apps\unrelated.exe",
                "2026-12-13T20:30:22.1+00:00",
            ),
            detailed_process_stop(42, 9, "2026-12-13T20:30:20.9+00:00"),
            scoped_file_event(42, "2026-12-13T20:30:20.5Z", r"C:\Apps\app.exe"),
            scoped_file_event(
                50,
                "2026-12-13T20:30:24Z",
                r"C:\Users\Fixture\first-run.txt",
            ),
            scoped_file_event(
                51,
                "2026-12-13T20:30:25Z",
                r"C:\Users\Fixture\unrelated.txt",
            ),
        ];
        let conversion = captured_change_records_with_options(
            &events,
            &CaptureRecordScope::default(),
            &CaptureRecordConversionOptions {
                process_scope: Some(CaptureRecordProcessScope {
                    root_process_id: 42,
                    include_descendants: true,
                }),
                include_post_install_processes: true,
                ..CaptureRecordConversionOptions::default()
            },
        );
        assert_eq!(
            scoped_file_paths(&conversion),
            vec![r"c:\apps\app.exe", r"c:\users\fixture\first-run.txt"]
        );
        assert_eq!(
            conversion.process_scope_excluded_records, 1,
            "an unwritten executable in the same directory must not be attributed by proximity"
        );
    }

    #[test]
    fn broad_post_install_scope_does_not_infer_images_from_same_directory_writes() {
        let events = vec![
            detailed_process_start(
                42,
                9,
                7,
                1,
                r"C:\Fixture\installer.exe",
                "2026-12-13T20:30:20.1+00:00",
            ),
            detailed_process_start(
                50,
                20,
                7,
                1,
                r"C:\Apps\app.exe",
                "2026-12-13T20:30:21.1+00:00",
            ),
            scoped_file_event(42, "2026-12-13T20:30:23Z", r"C:\Apps\readme.txt"),
            scoped_file_event(
                50,
                "2026-12-13T20:30:24Z",
                r"C:\Users\Fixture\first-run.txt",
            ),
        ];
        let conversion = captured_change_records_with_options(
            &events,
            &CaptureRecordScope::default(),
            &CaptureRecordConversionOptions {
                process_scope: Some(CaptureRecordProcessScope {
                    root_process_id: 42,
                    include_descendants: true,
                }),
                include_post_install_processes: true,
                ..CaptureRecordConversionOptions::default()
            },
        );
        assert_eq!(scoped_file_paths(&conversion), vec![r"c:\apps\readme.txt"]);
        assert_eq!(conversion.process_scope_excluded_records, 1);
    }

    #[test]
    fn post_install_image_scope_removes_first_run_records_when_disabled() {
        let events = vec![
            detailed_process_start(
                42,
                9,
                7,
                1,
                r"C:\Fixture\installer.exe",
                "2026-12-13T20:30:20.1+00:00",
            ),
            detailed_process_start(
                50,
                20,
                7,
                1,
                r"C:\Apps\app.exe",
                "2026-12-13T20:30:21.1+00:00",
            ),
            scoped_file_event(50, "2026-12-13T20:30:24Z", r"C:\Apps\first-run.txt"),
        ];
        let conversion = captured_change_records_with_options(
            &events,
            &CaptureRecordScope {
                file_root: Some(std::path::PathBuf::from(r"C:\Apps")),
                registry_root: None,
            },
            &CaptureRecordConversionOptions {
                process_scope: Some(CaptureRecordProcessScope {
                    root_process_id: 42,
                    include_descendants: true,
                }),
                include_post_install_processes: false,
                ..CaptureRecordConversionOptions::default()
            },
        );
        assert!(scoped_file_paths(&conversion).is_empty());
        assert_eq!(conversion.process_scope_excluded_records, 1);
    }

    fn detailed_process_stop(process_id: u32, sequence_number: u64, time: &str) -> CaptureEvent {
        CaptureEvent {
            provider: KERNEL_PROCESS_PROVIDER.into(),
            event_id: 2,
            system_time: Some(time.into()),
            subject_process_id: Some(process_id),
            process_sequence_number: Some(sequence_number),
            process_exit_time: Some(time.into()),
            ..CaptureEvent::default()
        }
    }

    fn detailed_process_start(
        process_id: u32,
        sequence_number: u64,
        parent_process_id: u32,
        parent_sequence_number: u64,
        image_name: &str,
        time: &str,
    ) -> CaptureEvent {
        CaptureEvent {
            provider: KERNEL_PROCESS_PROVIDER.into(),
            event_id: 1,
            system_time: Some(time.into()),
            subject_process_id: Some(process_id),
            parent_process_id: Some(parent_process_id),
            process_sequence_number: Some(sequence_number),
            parent_process_sequence_number: Some(parent_sequence_number),
            process_create_time: Some(time.into()),
            image_name: Some(image_name.into()),
            ..CaptureEvent::default()
        }
    }

    fn registry_open(
        key_object: &str,
        base_object: Option<&str>,
        relative_name: &str,
        disposition: u32,
    ) -> CaptureEvent {
        CaptureEvent {
            provider: KERNEL_REGISTRY_PROVIDER.into(),
            event_id: 2,
            status: Some(0),
            disposition: Some(disposition),
            key_object: Some(format!("0xffff{key_object}")),
            base_object: base_object.map(|object| format!("0xffff{object}")),
            base_name: Some(String::new()),
            relative_name: Some(relative_name.into()),
            ..CaptureEvent::default()
        }
    }
}
