use crate::error::CaptureError;
use crate::types::{CaptureEvent, ParsedCaptureTrace};

pub fn parse_tracerpt_xml(xml: &str) -> Result<Vec<CaptureEvent>, CaptureError> {
    Ok(parse_tracerpt_xml_detailed(xml)?.events)
}

pub fn parse_tracerpt_xml_detailed(xml: &str) -> Result<ParsedCaptureTrace, CaptureError> {
    parse_tracerpt_xml_detailed_with_limit(xml, usize::MAX)
}

pub fn parse_tracerpt_xml_detailed_with_limit(
    xml: &str,
    maximum_events: usize,
) -> Result<ParsedCaptureTrace, CaptureError> {
    let document =
        roxmltree::Document::parse(xml).map_err(|error| CaptureError::Xml(error.to_string()))?;
    let mut parsed = ParsedCaptureTrace::default();
    for event_node in document
        .descendants()
        .filter(|node| node.is_element() && node.tag_name().name() == "Event")
    {
        let Some(system) = child_element(event_node, "System") else {
            continue;
        };
        if parsed.events.len() >= maximum_events {
            return Err(CaptureError::ResourceLimit(format!(
                "tracerpt XML contains more than {maximum_events} events, exceeding the configured limit of {maximum_events}"
            )));
        }
        let event_id = child_text(system, "EventID")
            .and_then(|text| text.parse::<u32>().ok())
            .unwrap_or(0);
        let mut data = EventDataFields::default();
        for child in event_node.descendants() {
            if !child.is_element() || child.tag_name().name() != "Data" {
                continue;
            }
            let Some(name) = child.attribute("Name") else {
                continue;
            };
            let Some(value) = child.text() else {
                continue;
            };
            data.set_first(name, value);
        }
        if event_id == 0 {
            if let Some(events_lost) = parse_u64(data.events_lost) {
                parsed.events_lost = parsed.events_lost.saturating_add(events_lost);
            }
            if let Some(buffers_lost) = parse_u64(data.buffers_lost) {
                parsed.buffers_lost = parsed.buffers_lost.saturating_add(buffers_lost);
            }
        }
        let provider = child_element(system, "Provider")
            .and_then(|node| node.attribute("Name"))
            .unwrap_or("")
            .to_string();
        let execution = child_element(system, "Execution");
        let process_id = execution
            .and_then(|node| node.attribute("ProcessID"))
            .and_then(|text| text.parse::<u32>().ok());
        let thread_id = execution
            .and_then(|node| node.attribute("ThreadID"))
            .and_then(|text| text.parse::<u32>().ok());
        let rendering = child_element(event_node, "RenderingInfo");
        let rendered_task = rendering.and_then(|node| child_text(node, "Task"));
        let system_task = child_text(system, "Task");
        let rendered_opcode = rendering.and_then(|node| child_text(node, "Opcode"));
        let task = rendered_task
            .or(system_task)
            .filter(|text| !text.trim().is_empty() && text.trim() != "0")
            .or(rendered_opcode)
            .unwrap_or("0")
            .trim()
            .to_string();
        let file_name = data.file_name.or(data.file_path).map(str::to_string);
        let subject_process_id =
            parse_u64(data.process_id).and_then(|value| u32::try_from(value).ok());
        let parent_process_id =
            parse_u64(data.parent_process_id).and_then(|value| u32::try_from(value).ok());
        parsed.events.push(CaptureEvent {
            provider,
            event_id,
            system_time: child_element(system, "TimeCreated")
                .and_then(|node| node.attribute("SystemTime"))
                .map(str::to_string),
            process_id,
            thread_id,
            task,
            file_name,
            file_key: data.file_key.map(str::to_string),
            file_object: data.file_object.map(str::to_string),
            subject_process_id,
            parent_process_id,
            process_sequence_number: parse_u64(data.process_sequence_number)
                .or_else(|| parse_u64(data.sequence_number)),
            parent_process_sequence_number: parse_u64(data.parent_process_sequence_number),
            process_create_time: data.create_time.map(str::to_string),
            process_exit_time: data.exit_time.map(str::to_string),
            process_token_elevation_type: parse_u64(data.process_token_elevation_type)
                .and_then(|value| u32::try_from(value).ok()),
            process_token_is_elevated: parse_u64(data.process_token_is_elevated)
                .map(|value| value != 0),
            image_name: data.image_name.map(str::to_string),
            status: parse_status(data.status),
            disposition: parse_status(data.disposition),
            key_object: data
                .key_object
                .map(|value| value.trim().to_ascii_lowercase()),
            base_object: data
                .base_object
                .map(|value| value.trim().to_ascii_lowercase()),
            base_name: data.base_name.map(str::to_string),
            relative_name: data.relative_name.map(str::to_string),
            key_name: data.key_name.map(str::to_string),
            value_name: data.value_name.map(str::to_string),
        });
    }
    Ok(parsed)
}

#[derive(Default)]
struct EventDataFields<'a> {
    events_lost: Option<&'a str>,
    buffers_lost: Option<&'a str>,
    file_name: Option<&'a str>,
    file_path: Option<&'a str>,
    file_key: Option<&'a str>,
    file_object: Option<&'a str>,
    process_id: Option<&'a str>,
    parent_process_id: Option<&'a str>,
    process_sequence_number: Option<&'a str>,
    sequence_number: Option<&'a str>,
    parent_process_sequence_number: Option<&'a str>,
    create_time: Option<&'a str>,
    exit_time: Option<&'a str>,
    process_token_elevation_type: Option<&'a str>,
    process_token_is_elevated: Option<&'a str>,
    image_name: Option<&'a str>,
    status: Option<&'a str>,
    disposition: Option<&'a str>,
    key_object: Option<&'a str>,
    base_object: Option<&'a str>,
    base_name: Option<&'a str>,
    relative_name: Option<&'a str>,
    key_name: Option<&'a str>,
    value_name: Option<&'a str>,
}

impl<'a> EventDataFields<'a> {
    fn set_first(&mut self, name: &str, value: &'a str) {
        let slot = match name {
            "EventsLost" => &mut self.events_lost,
            "BuffersLost" => &mut self.buffers_lost,
            "FileName" => &mut self.file_name,
            "FilePath" => &mut self.file_path,
            "FileKey" => &mut self.file_key,
            "FileObject" => &mut self.file_object,
            "ProcessID" => &mut self.process_id,
            "ParentProcessID" => &mut self.parent_process_id,
            "ProcessSequenceNumber" => &mut self.process_sequence_number,
            "SequenceNumber" => &mut self.sequence_number,
            "ParentProcessSequenceNumber" => &mut self.parent_process_sequence_number,
            "CreateTime" => &mut self.create_time,
            "ExitTime" => &mut self.exit_time,
            "ProcessTokenElevationType" => &mut self.process_token_elevation_type,
            "ProcessTokenIsElevated" => &mut self.process_token_is_elevated,
            "ImageName" => &mut self.image_name,
            "Status" => &mut self.status,
            "Disposition" => &mut self.disposition,
            "KeyObject" => &mut self.key_object,
            "BaseObject" => &mut self.base_object,
            "BaseName" => &mut self.base_name,
            "RelativeName" => &mut self.relative_name,
            "KeyName" => &mut self.key_name,
            "ValueName" => &mut self.value_name,
            _ => return,
        };
        if slot.is_none() {
            *slot = Some(value);
        }
    }
}

fn parse_u64(value: Option<&str>) -> Option<u64> {
    value.and_then(|text| text.trim().parse::<u64>().ok())
}

fn parse_status(value: Option<&str>) -> Option<u32> {
    value.and_then(|text| {
        let text = text.trim();
        text.strip_prefix("0x")
            .or_else(|| text.strip_prefix("0X"))
            .and_then(|hex| u32::from_str_radix(hex, 16).ok())
            .or_else(|| text.parse::<u32>().ok())
    })
}

fn child_element<'a>(node: roxmltree::Node<'a, 'a>, name: &str) -> Option<roxmltree::Node<'a, 'a>> {
    node.children()
        .find(|child| child.is_element() && child.tag_name().name() == name)
}

fn child_text<'a>(node: roxmltree::Node<'a, 'a>, name: &str) -> Option<&'a str> {
    child_element(node, name).and_then(|child| child.text())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_process_times_and_rendered_task_names() {
        let xml = r#"<Events><Event><System><Provider Name="Microsoft-Windows-Kernel-Process"/><EventID>1</EventID><TimeCreated SystemTime="2026-12-13T20:30:23.494272800+00:00"/><Execution ProcessID="100" ThreadID="200"/><Task>1</Task></System><RenderingInfo><Task>ProcessStart</Task></RenderingInfo><EventData><Data Name="ProcessID">1234</Data><Data Name="ParentProcessID">42</Data><Data Name="ProcessSequenceNumber">99</Data><Data Name="ParentProcessSequenceNumber">7</Data><Data Name="CreateTime">2026-12-13T20:30:23.4942727+00:00</Data><Data Name="ImageName">\Device\HarddiskVolume3\Fixture\app.exe</Data></EventData></Event></Events>"#;
        let parsed = parse_tracerpt_xml_detailed(xml).unwrap();
        assert_eq!(parsed.events.len(), 1);
        let event = &parsed.events[0];
        assert_eq!(event.task, "ProcessStart");
        assert_eq!(event.subject_process_id, Some(1234));
        assert_eq!(event.process_sequence_number, Some(99));
        assert_eq!(
            event.process_create_time.as_deref(),
            Some("2026-12-13T20:30:23.4942727+00:00")
        );
    }

    #[test]
    fn parses_file_path_fallback_and_loss_counts() {
        let xml = r#"<Events><Event><System><Provider Name="Microsoft-Windows-Kernel-File"/><EventID>0</EventID></System><EventData><Data Name="EventsLost">3</Data><Data Name="BuffersLost">2</Data></EventData></Event><Event><System><Provider Name="Microsoft-Windows-Kernel-File"/><EventID>0</EventID></System><EventData><Data Name="EventsLost">4</Data><Data Name="BuffersLost">3</Data></EventData></Event><Event><System><Provider Name="Microsoft-Windows-Kernel-File"/><EventID>16</EventID><Execution ProcessID="1234"/></System><RenderingInfo><Task>RenamePath</Task></RenderingInfo><EventData><Data Name="FilePath">\Device\HarddiskVolume3\fixture\new.txt</Data></EventData></Event></Events>"#;
        let parsed = parse_tracerpt_xml_detailed(xml).unwrap();
        assert_eq!(parsed.events_lost, 7);
        assert_eq!(parsed.buffers_lost, 5);
        assert_eq!(parsed.events[2].task, "RenamePath");
        assert!(
            parsed.events[2]
                .file_name
                .as_deref()
                .is_some_and(|path| path.ends_with("new.txt"))
        );
    }

    #[test]
    fn event_limit_is_enforced_before_retaining_excess_events() {
        fn xml(events: usize) -> String {
            let mut xml = String::from("<Events>");
            for index in 0..events {
                xml.push_str(&format!(
                    r#"<Event><System><Provider Name="Microsoft-Windows-Kernel-File"/><EventID>16</EventID><Execution ProcessID="{index}"/></System></Event>"#
                ));
            }
            xml.push_str("</Events>");
            xml
        }

        let at_limit = xml(2);
        let parsed = parse_tracerpt_xml_detailed_with_limit(&at_limit, 2).unwrap();
        assert_eq!(parsed.events.len(), 2);
        let over_limit = xml(3);
        assert!(over_limit.len() < 1024);
        let error = parse_tracerpt_xml_detailed_with_limit(&over_limit, 2).unwrap_err();
        assert!(matches!(
            error,
            CaptureError::ResourceLimit(message) if message.contains("more than 2 events")
        ));
        let malformed = parse_tracerpt_xml_detailed_with_limit("<Events><Event>", 2).unwrap_err();
        assert!(matches!(malformed, CaptureError::Xml(_)));
        let zero_limit = parse_tracerpt_xml_detailed_with_limit(&at_limit, 0).unwrap_err();
        assert!(matches!(zero_limit, CaptureError::ResourceLimit(_)));
    }

    #[test]
    fn registry_opcode_names_and_object_identity_are_parsed() {
        let xml = r#"<Events><Event><System><Provider Name="Microsoft-Windows-Kernel-Registry"/><EventID>5</EventID><Task>0</Task><Opcode>36</Opcode><Execution ProcessID="42" ThreadID="7"/></System><EventData><Data Name="KeyObject">0xFFFFAAAABBBBCCCC</Data><Data Name="Status">0x0</Data><Data Name="KeyName"></Data><Data Name="ValueName">InstallDir</Data></EventData><RenderingInfo><Opcode>SetValueKey</Opcode></RenderingInfo></Event></Events>"#;
        let parsed = parse_tracerpt_xml_detailed(xml).unwrap();
        assert_eq!(parsed.events.len(), 1);
        assert_eq!(parsed.events[0].task, "SetValueKey");
        assert_eq!(
            parsed.events[0].key_object.as_deref(),
            Some("0xffffaaaabbbbcccc")
        );
    }
}
