use std::collections::{BTreeMap, BTreeSet};

use crate::paths::{
    canonical_file_identity_with_volume_map, normalize_path_identity_with_volume_map,
    relative_path_identity_pre_normalized, snapshot_volume_device_map,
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
    image_identity: Option<String>,
    canonical_image_identity: Option<String>,
    parent_process_id: Option<u32>,
    parent_sequence_number: Option<u64>,
    process_token_elevation_type: Option<u32>,
    process_token_is_elevated: Option<bool>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum IntervalMatch {
    None,
    Unique(usize),
    Ambiguous,
}

/// Closed lifetime intervals for one PID, swept once so attribution and parent
/// lookups do not scan every instance for every event even under heavy PID reuse.
#[derive(Debug)]
struct PidLifetimes {
    points: Vec<String>,
    point_matches: Vec<IntervalMatch>,
    gap_matches: Vec<IntervalMatch>,
}

impl PidLifetimes {
    fn build(instances: &[ProcessInstance], indices: &[usize]) -> Self {
        let mut points = Vec::with_capacity(indices.len() * 2);
        let mut starts_at: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
        let mut ends_at: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
        for &index in indices {
            let instance = &instances[index];
            points.push(instance.started_system_time.clone());
            starts_at
                .entry(instance.started_system_time.as_str())
                .or_default()
                .push(index);
            if let Some(ended) = instance.ended_system_time.as_deref() {
                points.push(ended.to_string());
                ends_at.entry(ended).or_default().push(index);
            }
        }
        points.sort();
        points.dedup();
        let mut active = BTreeSet::new();
        let mut point_matches = Vec::with_capacity(points.len());
        let mut gap_matches = Vec::with_capacity(points.len());
        let status = |active: &BTreeSet<usize>| match active.len() {
            0 => IntervalMatch::None,
            1 => IntervalMatch::Unique(*active.iter().next().expect("length checked")),
            _ => IntervalMatch::Ambiguous,
        };
        for point in &points {
            if let Some(starts) = starts_at.get(point.as_str()) {
                active.extend(starts.iter().copied());
            }
            point_matches.push(status(&active));
            if let Some(ends) = ends_at.get(point.as_str()) {
                for index in ends {
                    active.remove(index);
                }
            }
            gap_matches.push(status(&active));
        }
        Self {
            points,
            point_matches,
            gap_matches,
        }
    }

    fn lookup(&self, time: &str) -> IntervalMatch {
        let index = self.points.partition_point(|point| point.as_str() <= time);
        if index == 0 {
            return IntervalMatch::None;
        }
        if self.points[index - 1] == time {
            self.point_matches[index - 1]
        } else {
            self.gap_matches[index - 1]
        }
    }
}

pub(crate) struct ProcessInstanceTable {
    instances: Vec<ProcessInstance>,
    instances_by_pid: BTreeMap<u32, Vec<usize>>,
    instances_by_sequence: BTreeMap<(u32, u64), Vec<usize>>,
    instances_by_lifetime: BTreeMap<(u32, String, Option<String>), Vec<usize>>,
    pid_lifetimes: BTreeMap<u32, PidLifetimes>,
    parent_indices: Vec<Option<usize>>,
}

impl ProcessInstanceTable {
    pub(crate) fn from_events(events: &[CaptureEvent]) -> Self {
        let volume_map = snapshot_volume_device_map();
        Self::from_events_with_volume_map(events, &volume_map)
    }

    pub(crate) fn from_events_with_volume_map(
        events: &[CaptureEvent],
        volume_map: &BTreeMap<String, String>,
    ) -> Self {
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
        let mut group_start = 0usize;
        while group_start < starts.len() {
            let process_id = starts[group_start].1;
            let mut group_end = group_start + 1;
            while group_end < starts.len() && starts[group_end].1 == process_id {
                group_end += 1;
            }
            for index in group_start..group_end {
                let (_, process_id, started_system_time, event) = &starts[index];
                let next_start = (index + 1 < group_end).then(|| &starts[index + 1].2);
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
                let image_path = event.image_name.clone();
                let image_identity = image_path
                    .as_deref()
                    .map(|image| normalize_path_identity_with_volume_map(image, volume_map));
                let canonical_image_identity = image_path
                    .as_deref()
                    .map(|image| canonical_file_identity_with_volume_map(image, volume_map));
                instances.push(ProcessInstance {
                    process_id: *process_id,
                    sequence_number: event.process_sequence_number,
                    started_system_time: started_system_time.clone(),
                    ended_system_time: ended_system_time.cloned(),
                    image_path,
                    image_identity,
                    canonical_image_identity,
                    parent_process_id: event.parent_process_id,
                    parent_sequence_number: event.parent_process_sequence_number,
                    process_token_elevation_type: event.process_token_elevation_type,
                    process_token_is_elevated: event.process_token_is_elevated,
                });
            }
            group_start = group_end;
        }
        let mut instances_by_pid: BTreeMap<u32, Vec<usize>> = BTreeMap::new();
        let mut instances_by_sequence: BTreeMap<(u32, u64), Vec<usize>> = BTreeMap::new();
        let mut instances_by_lifetime: BTreeMap<(u32, String, Option<String>), Vec<usize>> =
            BTreeMap::new();
        for (index, instance) in instances.iter().enumerate() {
            instances_by_pid
                .entry(instance.process_id)
                .or_default()
                .push(index);
            if let Some(sequence) = instance.sequence_number {
                instances_by_sequence
                    .entry((instance.process_id, sequence))
                    .or_default()
                    .push(index);
            }
            instances_by_lifetime
                .entry((
                    instance.process_id,
                    instance.started_system_time.clone(),
                    instance.ended_system_time.clone(),
                ))
                .or_default()
                .push(index);
        }
        let pid_lifetimes = instances_by_pid
            .iter()
            .map(|(process_id, indices)| (*process_id, PidLifetimes::build(&instances, indices)))
            .collect();
        let mut table = Self {
            instances,
            instances_by_pid,
            instances_by_sequence,
            instances_by_lifetime,
            pid_lifetimes,
            parent_indices: Vec::new(),
        };
        let parent_indices = (0..table.instances.len())
            .map(|index| table.parent_instance_index(&table.instances[index]))
            .collect();
        table.parent_indices = parent_indices;
        table
    }

    pub(crate) fn attribution(&self, event: &CaptureEvent) -> CaptureAttribution {
        let Some(process_id) = event.process_id else {
            return CaptureAttribution {
                process_id: None,
                correlation: CaptureInstanceCorrelation::MissingProcessId,
                process_instance: None,
            };
        };
        if !self.instances_by_pid.contains_key(&process_id) {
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
        let matching = self
            .pid_lifetimes
            .get(&process_id)
            .map(|lifetimes| lifetimes.lookup(&system_time))
            .unwrap_or(IntervalMatch::None);
        match matching {
            IntervalMatch::Unique(index) => {
                let instance = &self.instances[index];
                CaptureAttribution {
                    process_id: Some(process_id),
                    correlation: CaptureInstanceCorrelation::UniqueProcessInstance,
                    process_instance: Some(ProcessInstanceEvidence {
                        sequence_number: instance.sequence_number,
                        image_path: instance.image_path.clone(),
                        image_identity: instance.image_identity.clone(),
                        started_system_time: instance.started_system_time.clone(),
                        ended_system_time: instance.ended_system_time.clone(),
                        parent_process_id: instance.parent_process_id,
                        parent_sequence_number: instance.parent_sequence_number,
                        process_token_elevation_type: instance.process_token_elevation_type,
                        process_token_is_elevated: instance.process_token_is_elevated,
                    }),
                }
            }
            IntervalMatch::None => CaptureAttribution {
                process_id: Some(process_id),
                correlation: CaptureInstanceCorrelation::OutsideObservedLifetimes,
                process_instance: None,
            },
            IntervalMatch::Ambiguous => CaptureAttribution {
                process_id: Some(process_id),
                correlation: CaptureInstanceCorrelation::AmbiguousOverlappingLifetimes,
                process_instance: None,
            },
        }
    }

    pub(crate) fn is_excluded_process(
        &self,
        attribution: &CaptureAttribution,
        process_image_paths: &BTreeSet<String>,
        process_image_names: &BTreeSet<String>,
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
            if let Some(image_identity) = instance.canonical_image_identity.as_deref() {
                if process_image_paths.contains(image_identity) {
                    return true;
                }
                if let Some(file_name) = image_identity.rsplit('\\').next()
                    && process_image_names.contains(file_name)
                {
                    return true;
                }
            }
            let Some(parent_index) = self.parent_indices[current_index] else {
                return false;
            };
            current_index = parent_index;
        }
    }

    pub(crate) fn root_instance_resolution(
        &self,
        root_process_id: u32,
    ) -> (CaptureProcessRootResolution, Option<usize>, usize) {
        let Some(candidates) = self.instances_by_pid.get(&root_process_id) else {
            return (CaptureProcessRootResolution::NoObservedStart, None, 0);
        };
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
        let _ = volume_map;
        self.attributed_image_identity(attribution)
            .is_some_and(|image_identity| {
                relative_path_identity_pre_normalized(&image_identity, file_root_identity).is_some()
            })
    }

    pub(crate) fn attributed_image_identity(
        &self,
        attribution: &CaptureAttribution,
    ) -> Option<String> {
        let index = self.attributed_instance_index(attribution)?;
        self.instances[index].canonical_image_identity.clone()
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
    ) -> Vec<usize> {
        if process_image_paths.is_empty() {
            return Vec::new();
        }
        self.instances
            .iter()
            .enumerate()
            .filter_map(|(index, instance)| {
                process_image_paths
                    .contains(instance.canonical_image_identity.as_deref()?)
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
            let Some(parent_index) = self.parent_indices[current_index] else {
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
        if !self.instances_by_pid.contains_key(&process_id) {
            return None;
        }
        if let Some(sequence_number) = evidence.sequence_number
            && let Some(exact) = self
                .instances_by_sequence
                .get(&(process_id, sequence_number))
            && exact.len() == 1
        {
            return Some(exact[0]);
        }
        let key = (
            process_id,
            evidence.started_system_time.clone(),
            evidence.ended_system_time.clone(),
        );
        self.instances_by_lifetime
            .get(&key)
            .filter(|matches| matches.len() == 1)
            .map(|matches| matches[0])
    }

    fn parent_instance_index(&self, instance: &ProcessInstance) -> Option<usize> {
        let parent_process_id = instance.parent_process_id?;
        let all_candidates = self.instances_by_pid.get(&parent_process_id)?;
        if let Some(parent_sequence_number) = instance.parent_sequence_number
            && let Some(exact) = self
                .instances_by_sequence
                .get(&(parent_process_id, parent_sequence_number))
            && exact.len() == 1
        {
            let index = exact[0];
            return (!process_token_privilege_differs(instance, &self.instances[index]))
                .then_some(index);
        }
        if let Some(lifetimes) = self.pid_lifetimes.get(&parent_process_id) {
            match lifetimes.lookup(&instance.started_system_time) {
                IntervalMatch::None => return None,
                IntervalMatch::Unique(index) => {
                    return (!process_token_privilege_differs(instance, &self.instances[index]))
                        .then_some(index);
                }
                IntervalMatch::Ambiguous => {}
            }
        }
        let lifetime_matches = all_candidates
            .iter()
            .copied()
            .filter(|index| {
                let parent = &self.instances[*index];
                !process_token_privilege_differs(instance, parent)
                    && parent.started_system_time <= instance.started_system_time
                    && parent
                        .ended_system_time
                        .as_ref()
                        .is_none_or(|ended| instance.started_system_time <= *ended)
            })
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
            image_identity: instance.image_identity,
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

    #[test]
    fn recorded_volume_map_normalizes_process_images_once_for_attribution() {
        let mut start = process_event(
            1,
            42,
            9,
            "2026-12-13T20:30:20.1+00:00",
            "2026-12-13T20:30:20.2+00:00",
        );
        start.image_name = Some(r"\Device\HarddiskVolume7\Apps\tool.exe".into());
        let events = vec![
            start,
            process_event(
                2,
                42,
                9,
                "2026-12-13T20:30:30.1+00:00",
                "2026-12-13T20:30:30.2+00:00",
            ),
        ];
        let volume_map =
            BTreeMap::from([(r"\device\harddiskvolume7".to_string(), "z:".to_string())]);
        let table = ProcessInstanceTable::from_events_with_volume_map(&events, &volume_map);
        let file_event = CaptureEvent {
            process_id: Some(42),
            system_time: Some("2026-12-13T20:30:25Z".into()),
            ..CaptureEvent::default()
        };
        let attribution = table.attribution(&file_event);
        let evidence = attribution
            .process_instance
            .as_ref()
            .expect("unique lifetime");
        assert_eq!(
            evidence.image_identity.as_deref(),
            Some(r"z:\apps\tool.exe")
        );
        assert_eq!(
            table.attributed_image_identity(&attribution).as_deref(),
            Some(r"z:\apps\tool.exe")
        );
        assert!(table.attributed_image_is_within_root(&attribution, r"z:\apps", &volume_map));
        assert_eq!(
            table.process_instance_indices_matching_image_paths(&BTreeSet::from([
                r"z:\apps\tool.exe".to_string()
            ])),
            vec![0]
        );
    }

    #[test]
    fn overlapping_reused_pid_lifetimes_stay_ambiguous_and_missing_evidence_is_conservative() {
        let events = vec![
            process_event(1, 42, 1, "2026-12-13T20:30:20Z", "2026-12-13T20:30:20Z"),
            process_event(1, 42, 2, "2026-12-13T20:30:30Z", "2026-12-13T20:30:30Z"),
        ];
        let table = ProcessInstanceTable::from_events_with_volume_map(&events, &BTreeMap::new());
        let unique = table.attribution(&CaptureEvent {
            process_id: Some(42),
            system_time: Some("2026-12-13T20:30:25Z".into()),
            ..CaptureEvent::default()
        });
        assert_eq!(
            unique.correlation,
            CaptureInstanceCorrelation::UniqueProcessInstance
        );
        assert_eq!(unique.process_instance.unwrap().sequence_number, Some(1));
        let ambiguous = table.attribution(&CaptureEvent {
            process_id: Some(42),
            system_time: Some("2026-12-13T20:30:30Z".into()),
            ..CaptureEvent::default()
        });
        assert_eq!(
            ambiguous.correlation,
            CaptureInstanceCorrelation::AmbiguousOverlappingLifetimes
        );
        let missing_time = table.attribution(&CaptureEvent {
            process_id: Some(42),
            system_time: None,
            ..CaptureEvent::default()
        });
        assert_eq!(
            missing_time.correlation,
            CaptureInstanceCorrelation::MissingEventTimestamp
        );
        let outside = table.attribution(&CaptureEvent {
            process_id: Some(42),
            system_time: Some("2026-12-13T20:30:10Z".into()),
            ..CaptureEvent::default()
        });
        assert_eq!(
            outside.correlation,
            CaptureInstanceCorrelation::OutsideObservedLifetimes
        );
        let no_start = table.attribution(&CaptureEvent {
            process_id: Some(99),
            system_time: Some("2026-12-13T20:30:25Z".into()),
            ..CaptureEvent::default()
        });
        assert_eq!(
            no_start.correlation,
            CaptureInstanceCorrelation::NoObservedStart
        );
    }

    #[test]
    fn synthetic_hundred_thousand_events_with_pid_reuse_attribute_in_indexed_time() {
        fn time(seconds: u64) -> String {
            format!(
                "2026-01-01T{:02}:{:02}:{:02}Z",
                seconds / 3600,
                (seconds % 3600) / 60,
                seconds % 60
            )
        }
        const LIFETIMES: u64 = 25_000;
        let volume_map =
            BTreeMap::from([(r"\device\harddiskvolume7".to_string(), "z:".to_string())]);
        let mut events = Vec::with_capacity(100_000);
        let mut unrelated_start = process_event(1, 43, 1, &time(0), &time(0));
        unrelated_start.image_name = Some(r"C:\Windows\System32\other.exe".into());
        events.push(unrelated_start);
        for index in 0..LIFETIMES {
            let start_time = index * 3;
            let mut start = process_event(1, 42, index + 1, &time(start_time), &time(start_time));
            start.image_name = Some(r"\Device\HarddiskVolume7\App\tool.exe".into());
            events.push(start);
            events.push(process_event(
                2,
                42,
                index + 1,
                &time(start_time + 1),
                &time(start_time + 1),
            ));
            events.push(CaptureEvent {
                provider: crate::types::KERNEL_FILE_PROVIDER.into(),
                event_id: 16,
                task: "Write".into(),
                process_id: Some(42),
                system_time: Some(time(start_time)),
                file_name: Some(format!(r"C:\Fixture\file-{index}.txt")),
                ..CaptureEvent::default()
            });
            events.push(CaptureEvent {
                provider: crate::types::KERNEL_FILE_PROVIDER.into(),
                event_id: 16,
                task: "Write".into(),
                process_id: Some(42),
                system_time: Some(time(start_time + 2)),
                file_name: Some(format!(r"C:\Fixture\gap-{index}.txt")),
                ..CaptureEvent::default()
            });
        }
        let table = ProcessInstanceTable::from_events_with_volume_map(&events, &volume_map);
        for index in 0..LIFETIMES {
            let inside = table.attribution(&events[3 + index as usize * 4]);
            assert_eq!(
                inside.correlation,
                CaptureInstanceCorrelation::UniqueProcessInstance
            );
            let evidence = inside.process_instance.unwrap();
            assert_eq!(evidence.sequence_number, Some(index + 1));
            assert_eq!(evidence.image_identity.as_deref(), Some(r"z:\app\tool.exe"));
            let gap = table.attribution(&events[4 + index as usize * 4]);
            assert_eq!(
                gap.correlation,
                CaptureInstanceCorrelation::OutsideObservedLifetimes
            );
        }
    }
}
