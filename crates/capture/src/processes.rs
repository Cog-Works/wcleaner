use std::collections::{BTreeMap, BTreeSet};

use crate::paths::{
    canonical_file_identity_with_volume_map, normalize_path_identity,
    relative_path_identity_with_volume_map,
};
use crate::time::normalized_capture_system_time;
use crate::types::{
    CaptureAttribution, CaptureEvent, CaptureInstanceCorrelation, CaptureProcessRootResolution,
    CapturedProcessInstance, KERNEL_PROCESS_PROVIDER, ProcessInstanceEvidence,
};

#[derive(Clone, Debug)]
struct ProcessInstance {
    process_id: u32,
    sequence_number: Option<u64>,
    started_system_time: String,
    ended_system_time: Option<String>,
    image_path: Option<String>,
    parent_process_id: Option<u32>,
    parent_sequence_number: Option<u64>,
    process_token_elevation_type: Option<u32>,
    process_token_is_elevated: Option<bool>,
}

pub(crate) struct ProcessInstanceTable {
    instances: Vec<ProcessInstance>,
}

impl ProcessInstanceTable {
    pub(crate) fn from_events(events: &[CaptureEvent]) -> Self {
        let mut starts = Vec::new();
        let mut stops = BTreeMap::new();
        let mut seen_start_instances = BTreeSet::new();
        for (event_index, event) in events.iter().enumerate() {
            if event.provider != KERNEL_PROCESS_PROVIDER || !matches!(event.event_id, 1 | 2) {
                continue;
            }
            let Some(process_id) = event.subject_process_id else {
                continue;
            };
            let exact_process_time = match event.event_id {
                1 => event
                    .process_create_time
                    .as_deref()
                    .and_then(normalized_capture_system_time),
                2 => event
                    .process_exit_time
                    .as_deref()
                    .and_then(normalized_capture_system_time),
                _ => None,
            };
            let Some(system_time) = exact_process_time.or_else(|| {
                event
                    .system_time
                    .as_deref()
                    .and_then(normalized_capture_system_time)
            }) else {
                continue;
            };
            if event.event_id == 1 {
                if event
                    .process_sequence_number
                    .is_some_and(|sequence| !seen_start_instances.insert((process_id, sequence)))
                {
                    continue;
                }
                starts.push((event_index, process_id, system_time, event));
            } else if let Some(sequence) = event.process_sequence_number {
                stops.entry((process_id, sequence)).or_insert(system_time);
            }
        }
        starts.sort_by_key(|(event_index, process_id, system_time, _)| {
            (*process_id, system_time.clone(), *event_index)
        });
        let mut instances = Vec::new();
        for (index, (_, process_id, started_system_time, event)) in starts.iter().enumerate() {
            let next_start = starts[index + 1..]
                .iter()
                .find(|(_, next_process_id, _, _)| next_process_id == process_id)
                .map(|(_, _, next_started, _)| next_started);
            let stopped = event
                .process_sequence_number
                .and_then(|sequence| stops.get(&(*process_id, sequence)));
            let ended_system_time = match (stopped, next_start) {
                (Some(stopped), Some(next_started)) => Some(stopped.min(next_started)),
                (Some(stopped), None) => Some(stopped),
                (None, Some(next_started)) => Some(next_started),
                (None, None) => None,
            };
            if ended_system_time.is_some_and(|ended| ended < started_system_time) {
                continue;
            }
            instances.push(ProcessInstance {
                process_id: *process_id,
                sequence_number: event.process_sequence_number,
                started_system_time: started_system_time.clone(),
                ended_system_time: ended_system_time.cloned(),
                image_path: event.image_name.clone(),
                parent_process_id: event.parent_process_id,
                parent_sequence_number: event.parent_process_sequence_number,
                process_token_elevation_type: event.process_token_elevation_type,
                process_token_is_elevated: event.process_token_is_elevated,
            });
        }
        Self { instances }
    }

    pub(crate) fn attribution(&self, event: &CaptureEvent) -> CaptureAttribution {
        let Some(process_id) = event.process_id else {
            return CaptureAttribution {
                process_id: None,
                correlation: CaptureInstanceCorrelation::MissingProcessId,
                process_instance: None,
            };
        };
        let process_instances = self
            .instances
            .iter()
            .filter(|instance| instance.process_id == process_id)
            .collect::<Vec<_>>();
        if process_instances.is_empty() {
            return CaptureAttribution {
                process_id: Some(process_id),
                correlation: CaptureInstanceCorrelation::NoObservedStart,
                process_instance: None,
            };
        }
        let Some(system_time) = event
            .system_time
            .as_deref()
            .and_then(normalized_capture_system_time)
        else {
            return CaptureAttribution {
                process_id: Some(process_id),
                correlation: CaptureInstanceCorrelation::MissingEventTimestamp,
                process_instance: None,
            };
        };
        let matching = process_instances
            .iter()
            .filter(|instance| {
                instance.started_system_time.as_str() <= system_time.as_str()
                    && instance
                        .ended_system_time
                        .as_deref()
                        .is_none_or(|stopped| system_time.as_str() <= stopped)
            })
            .copied()
            .collect::<Vec<_>>();
        if matching.len() == 1 {
            let instance = matching[0];
            CaptureAttribution {
                process_id: Some(process_id),
                correlation: CaptureInstanceCorrelation::UniqueProcessInstance,
                process_instance: Some(ProcessInstanceEvidence {
                    sequence_number: instance.sequence_number,
                    image_path: instance.image_path.clone(),
                    image_identity: instance.image_path.as_deref().map(normalize_path_identity),
                    started_system_time: instance.started_system_time.clone(),
                    ended_system_time: instance.ended_system_time.clone(),
                    parent_process_id: instance.parent_process_id,
                    parent_sequence_number: instance.parent_sequence_number,
                    process_token_elevation_type: instance.process_token_elevation_type,
                    process_token_is_elevated: instance.process_token_is_elevated,
                }),
            }
        } else if matching.is_empty() {
            CaptureAttribution {
                process_id: Some(process_id),
                correlation: CaptureInstanceCorrelation::OutsideObservedLifetimes,
                process_instance: None,
            }
        } else {
            CaptureAttribution {
                process_id: Some(process_id),
                correlation: CaptureInstanceCorrelation::AmbiguousOverlappingLifetimes,
                process_instance: None,
            }
        }
    }

    pub(crate) fn is_excluded_process(
        &self,
        attribution: &CaptureAttribution,
        process_image_paths: &BTreeSet<String>,
        process_image_names: &BTreeSet<String>,
        volume_map: &BTreeMap<String, String>,
    ) -> bool {
        if process_image_paths.is_empty() && process_image_names.is_empty() {
            return false;
        }
        let Some(mut current_index) = self.attributed_instance_index(attribution) else {
            return false;
        };
        let mut visited = BTreeSet::new();
        loop {
            if !visited.insert(current_index) {
                return false;
            }
            let instance = &self.instances[current_index];
            if let Some(image_identity) = instance
                .image_path
                .as_deref()
                .map(|image| canonical_file_identity_with_volume_map(image, volume_map))
            {
                if process_image_paths.contains(&image_identity) {
                    return true;
                }
                if let Some(file_name) = image_identity.rsplit('\\').next()
                    && process_image_names.contains(file_name)
                {
                    return true;
                }
            }
            let Some(parent_index) = self.parent_instance_index(instance) else {
                return false;
            };
            current_index = parent_index;
        }
    }

    pub(crate) fn root_instance_resolution(
        &self,
        root_process_id: u32,
    ) -> (CaptureProcessRootResolution, Option<usize>, usize) {
        let candidates = self
            .instances
            .iter()
            .enumerate()
            .filter(|(_, instance)| instance.process_id == root_process_id)
            .map(|(index, _)| index)
            .collect::<Vec<_>>();
        match candidates.len() {
            0 => (CaptureProcessRootResolution::NoObservedStart, None, 0),
            1 => (
                CaptureProcessRootResolution::Resolved,
                Some(candidates[0]),
                1,
            ),
            count => (
                CaptureProcessRootResolution::AmbiguousProcessInstances,
                None,
                count,
            ),
        }
    }

    pub(crate) fn attributed_image_is_within_root(
        &self,
        attribution: &CaptureAttribution,
        file_root_identity: &str,
        volume_map: &BTreeMap<String, String>,
    ) -> bool {
        self.attributed_image_identity(attribution, volume_map)
            .is_some_and(|image_identity| {
                relative_path_identity_with_volume_map(
                    &image_identity,
                    file_root_identity,
                    volume_map,
                )
                .is_some()
            })
    }

    pub(crate) fn attributed_image_identity(
        &self,
        attribution: &CaptureAttribution,
        volume_map: &BTreeMap<String, String>,
    ) -> Option<String> {
        let index = self.attributed_instance_index(attribution)?;
        self.instances[index]
            .image_path
            .as_deref()
            .map(|image| canonical_file_identity_with_volume_map(image, volume_map))
    }

    pub(crate) fn attribution_started_after_instance_end(
        &self,
        attribution: &CaptureAttribution,
        ended_instance_index: usize,
    ) -> bool {
        let Some(index) = self.attributed_instance_index(attribution) else {
            return false;
        };
        let Some(ended) = self.instances[ended_instance_index]
            .ended_system_time
            .as_deref()
        else {
            return false;
        };
        self.instances[index].started_system_time.as_str() >= ended
    }

    pub(crate) fn process_instance_indices_matching_image_paths(
        &self,
        process_image_paths: &BTreeSet<String>,
        volume_map: &BTreeMap<String, String>,
    ) -> Vec<usize> {
        if process_image_paths.is_empty() {
            return Vec::new();
        }
        self.instances
            .iter()
            .enumerate()
            .filter_map(|(index, instance)| {
                let image_identity = instance
                    .image_path
                    .as_deref()
                    .map(|image| canonical_file_identity_with_volume_map(image, volume_map))?;
                process_image_paths
                    .contains(&image_identity)
                    .then_some(index)
            })
            .collect()
    }

    pub(crate) fn is_in_any_process_root(
        &self,
        attribution: &CaptureAttribution,
        root_instance_indices: &[usize],
        include_descendants: bool,
    ) -> bool {
        let Some(mut current_index) = self.attributed_instance_index(attribution) else {
            return false;
        };
        let mut visited = BTreeSet::new();
        loop {
            if root_instance_indices.contains(&current_index) {
                return true;
            }
            if !include_descendants || !visited.insert(current_index) {
                return false;
            }
            let Some(parent_index) = self.parent_instance_index(&self.instances[current_index])
            else {
                return false;
            };
            current_index = parent_index;
        }
    }

    pub(crate) fn is_in_process_scope(
        &self,
        attribution: &CaptureAttribution,
        root_instance_index: usize,
        include_descendants: bool,
    ) -> bool {
        self.is_in_any_process_root(attribution, &[root_instance_index], include_descendants)
    }

    fn attributed_instance_index(&self, attribution: &CaptureAttribution) -> Option<usize> {
        let process_id = attribution.process_id?;
        let evidence = attribution.process_instance.as_ref()?;
        let candidates = self
            .instances
            .iter()
            .enumerate()
            .filter(|(_, instance)| instance.process_id == process_id)
            .collect::<Vec<_>>();
        if let Some(sequence_number) = evidence.sequence_number {
            let exact = candidates
                .iter()
                .filter(|(_, instance)| instance.sequence_number == Some(sequence_number))
                .map(|(index, _)| *index)
                .collect::<Vec<_>>();
            if exact.len() == 1 {
                return exact[0].into();
            }
        }
        let matching_evidence = candidates
            .iter()
            .filter(|(_, instance)| {
                instance.started_system_time == evidence.started_system_time
                    && instance.ended_system_time == evidence.ended_system_time
            })
            .map(|(index, _)| *index)
            .collect::<Vec<_>>();
        (matching_evidence.len() == 1).then(|| matching_evidence[0])
    }

    fn parent_instance_index(&self, instance: &ProcessInstance) -> Option<usize> {
        let parent_process_id = instance.parent_process_id?;
        let all_candidates = self
            .instances
            .iter()
            .enumerate()
            .filter(|(_, parent)| parent.process_id == parent_process_id)
            .collect::<Vec<_>>();
        if let Some(parent_sequence_number) = instance.parent_sequence_number {
            let exact = all_candidates
                .iter()
                .filter(|(_, parent)| parent.sequence_number == Some(parent_sequence_number))
                .map(|(index, _)| *index)
                .collect::<Vec<_>>();
            if exact.len() == 1 {
                let index = exact[0];
                return (!process_token_privilege_differs(instance, &self.instances[index]))
                    .then_some(index);
            }
        }
        let candidates = all_candidates
            .into_iter()
            .filter(|(_, parent)| !process_token_privilege_differs(instance, parent))
            .collect::<Vec<_>>();
        let lifetime_matches = candidates
            .iter()
            .filter(|(_, parent)| {
                parent.started_system_time <= instance.started_system_time
                    && parent
                        .ended_system_time
                        .as_ref()
                        .is_none_or(|ended| instance.started_system_time <= *ended)
            })
            .map(|(index, _)| *index)
            .collect::<Vec<_>>();
        (lifetime_matches.len() == 1).then(|| lifetime_matches[0])
    }
}

/// Exposes every uniquely observed process lifetime as immutable capture data.
/// Processes already running before capture have no start event and therefore
/// no instance; consumers must not infer their existence or role by guessing.
pub fn captured_process_instances(events: &[CaptureEvent]) -> Vec<CapturedProcessInstance> {
    ProcessInstanceTable::from_events(events)
        .instances
        .into_iter()
        .map(|instance| CapturedProcessInstance {
            process_id: instance.process_id,
            sequence_number: instance.sequence_number,
            image_identity: instance.image_path.as_deref().map(normalize_path_identity),
            image_path: instance.image_path,
            started_system_time: instance.started_system_time,
            ended_system_time: instance.ended_system_time,
            parent_process_id: instance.parent_process_id,
            parent_sequence_number: instance.parent_sequence_number,
            process_token_elevation_type: instance.process_token_elevation_type,
            process_token_is_elevated: instance.process_token_is_elevated,
        })
        .collect()
}

fn process_token_privilege_differs(subject: &ProcessInstance, parent: &ProcessInstance) -> bool {
    (subject.process_token_elevation_type.is_some()
        && parent.process_token_elevation_type.is_some()
        && subject.process_token_elevation_type != parent.process_token_elevation_type)
        || (subject.process_token_is_elevated.is_some()
            && parent.process_token_is_elevated.is_some()
            && subject.process_token_is_elevated != parent.process_token_is_elevated)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn process_event(
        event_id: u32,
        process_id: u32,
        sequence: u64,
        time: &str,
        system_time: &str,
    ) -> CaptureEvent {
        CaptureEvent {
            provider: KERNEL_PROCESS_PROVIDER.into(),
            event_id,
            system_time: Some(system_time.into()),
            subject_process_id: Some(process_id),
            parent_process_id: Some(7),
            process_sequence_number: Some(sequence),
            parent_process_sequence_number: Some(1),
            process_create_time: (event_id == 1).then(|| time.to_string()),
            process_exit_time: (event_id == 2).then(|| time.to_string()),
            image_name: (event_id == 1).then(|| r"C:\Fixture\app.exe".to_string()),
            ..CaptureEvent::default()
        }
    }

    #[test]
    fn unique_process_instance_exposes_attribution_evidence() {
        let events = vec![
            process_event(
                1,
                42,
                9,
                "2026-12-13T20:30:20.1+00:00",
                "2026-12-13T20:30:20.2+00:00",
            ),
            process_event(
                2,
                42,
                9,
                "2026-12-13T20:30:30.1+00:00",
                "2026-12-13T20:30:30.2+00:00",
            ),
        ];
        let table = ProcessInstanceTable::from_events(&events);
        let file_event = CaptureEvent {
            process_id: Some(42),
            system_time: Some("2026-12-13T20:30:25Z".into()),
            ..CaptureEvent::default()
        };
        let attribution = table.attribution(&file_event);
        assert_eq!(
            attribution.correlation,
            CaptureInstanceCorrelation::UniqueProcessInstance
        );
        let instance = attribution.process_instance.unwrap();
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
    fn captured_process_instances_expose_observed_lifetimes_as_data() {
        let mut first_start = process_event(
            1,
            42,
            9,
            "2026-12-13T20:30:20.1+00:00",
            "2026-12-13T20:30:20.2+00:00",
        );
        first_start.process_token_elevation_type = Some(1);
        first_start.process_token_is_elevated = Some(false);
        let events = vec![
            first_start,
            process_event(
                2,
                42,
                9,
                "2026-12-13T20:30:21.1+00:00",
                "2026-12-13T20:30:21.2+00:00",
            ),
            process_event(
                1,
                42,
                10,
                "2026-12-13T20:30:30.1+00:00",
                "2026-12-13T20:30:30.2+00:00",
            ),
        ];
        let instances = captured_process_instances(&events);
        assert_eq!(instances.len(), 2);
        assert_eq!(instances[0].process_id, 42);
        assert_eq!(instances[0].sequence_number, Some(9));
        assert_eq!(
            instances[0].image_identity.as_deref(),
            Some(r"c:\fixture\app.exe")
        );
        assert_eq!(
            instances[0].started_system_time,
            "2026-12-13T20:30:20.100000000+00:00"
        );
        assert_eq!(
            instances[0].ended_system_time.as_deref(),
            Some("2026-12-13T20:30:21.100000000+00:00")
        );
        assert_eq!(instances[0].parent_process_id, Some(7));
        assert_eq!(instances[0].parent_sequence_number, Some(1));
        assert_eq!(instances[0].process_token_elevation_type, Some(1));
        assert_eq!(instances[0].process_token_is_elevated, Some(false));
        assert_eq!(instances[1].sequence_number, Some(10));
        assert_eq!(instances[1].ended_system_time, None);
        assert!(
            instances.iter().all(|instance| instance.process_id != 7),
            "parent processes without observed start events are data absence, not inferred instances"
        );
    }

    #[test]
    fn events_outside_reused_pid_lifetimes_do_not_guess_instance() {
        let events = vec![
            process_event(
                1,
                42,
                9,
                "2026-12-13T20:30:20.1+00:00",
                "2026-12-13T20:30:20.2+00:00",
            ),
            process_event(
                2,
                42,
                9,
                "2026-12-13T20:30:21.1+00:00",
                "2026-12-13T20:30:21.2+00:00",
            ),
            process_event(
                1,
                42,
                10,
                "2026-12-13T20:30:30.1+00:00",
                "2026-12-13T20:30:30.2+00:00",
            ),
        ];
        let table = ProcessInstanceTable::from_events(&events);
        let file_event = CaptureEvent {
            process_id: Some(42),
            system_time: Some("2026-12-13T20:30:25Z".into()),
            ..CaptureEvent::default()
        };
        let attribution = table.attribution(&file_event);
        assert_eq!(
            attribution.correlation,
            CaptureInstanceCorrelation::OutsideObservedLifetimes
        );
        assert_eq!(attribution.process_instance, None);
    }
}
