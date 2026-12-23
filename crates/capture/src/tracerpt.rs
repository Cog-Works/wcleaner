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
        if event_id == 0 {
            if let Some(events_lost) = event_data_u64(event_node, "EventsLost") {
                parsed.events_lost = parsed.events_lost.saturating_add(events_lost);
            }
            if let Some(buffers_lost) = event_data_u64(event_node, "BuffersLost") {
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
        let rendered_task =
            child_element(event_node, "RenderingInfo").and_then(|node| child_text(node, "Task"));
        let system_task = child_text(system, "Task");
        let rendered_opcode =
            child_element(event_node, "RenderingInfo").and_then(|node| child_text(node, "Opcode"));
        let task = rendered_task
            .or(system_task)
            .filter(|text| !text.trim().is_empty() && text.trim() != "0")
            .or(rendered_opcode)
            .unwrap_or_else(|| "0".into())
            .trim()
            .to_string();
        let file_name = event_data_text(event_node, "FileName")
            .or_else(|| event_data_text(event_node, "FilePath"));
        let subject_process_id =
            event_data_u64(event_node, "ProcessID").and_then(|value| u32::try_from(value).ok());
        let parent_process_id = event_data_u64(event_node, "ParentProcessID")
            .and_then(|value| u32::try_from(value).ok());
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
            file_key: event_data_text(event_node, "FileKey"),
            file_object: event_data_text(event_node, "FileObject"),
            subject_process_id,
            parent_process_id,
            process_sequence_number: event_data_u64(event_node, "ProcessSequenceNumber")
                .or_else(|| event_data_u64(event_node, "SequenceNumber")),
            parent_process_sequence_number: event_data_u64(
                event_node,
                "ParentProcessSequenceNumber",
            ),
            process_create_time: event_data_text(event_node, "CreateTime"),
            process_exit_time: event_data_text(event_node, "ExitTime"),
            process_token_elevation_type: event_data_u64(event_node, "ProcessTokenElevationType")
                .and_then(|value| u32::try_from(value).ok()),
            process_token_is_elevated: event_data_u64(event_node, "ProcessTokenIsElevated")
                .map(|value| value != 0),
            image_name: event_data_text(event_node, "ImageName"),
            status: event_data_status(event_node, "Status"),
            disposition: event_data_status(event_node, "Disposition"),
            key_object: event_data_text(event_node, "KeyObject")
                .map(|value| value.trim().to_ascii_lowercase()),
            base_object: event_data_text(event_node, "BaseObject")
                .map(|value| value.trim().to_ascii_lowercase()),
            base_name: event_data_text(event_node, "BaseName"),
            relative_name: event_data_text(event_node, "RelativeName"),
            key_name: event_data_text(event_node, "KeyName"),
            value_name: event_data_text(event_node, "ValueName"),
        });
    }
    Ok(parsed)
}

fn event_data_text(node: roxmltree::Node<'_, '_>, name: &str) -> Option<String> {
    node.descendants()
        .find(|child| {
            child.is_element()
                && child.tag_name().name() == "Data"
                && child.attribute("Name") == Some(name)
        })
        .and_then(|child| child.text())
        .map(str::to_string)
}

fn event_data_u64(node: roxmltree::Node<'_, '_>, name: &str) -> Option<u64> {
    event_data_text(node, name).and_then(|text| text.trim().parse::<u64>().ok())
}

fn event_data_status(node: roxmltree::Node<'_, '_>, name: &str) -> Option<u32> {
    event_data_text(node, name).and_then(|text| {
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

fn child_text(node: roxmltree::Node<'_, '_>, name: &str) -> Option<String> {
    child_element(node, name)
        .and_then(|child| child.text())
        .map(str::to_string)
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
