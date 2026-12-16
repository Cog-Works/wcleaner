pub mod list;

use serde::Serialize;
use wcleaner_core::InstallEntry;
use wcleaner_trace_library::TraceLogSummary;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InventoryExportFormat {
    Txt,
    Html,
    Xls,
    Csv,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct InventoryExportRow {
    pub stable_id: String,
    pub display_name: String,
    pub version: String,
    pub publisher: String,
    pub install_location: String,
    pub uninstall_command: String,
    pub registry_key: String,
    pub product_id: String,
    pub account_scope: String,
    pub kind: String,
    pub size_bytes: Option<u64>,
    pub hidden: bool,
    pub system_component: bool,
}

impl From<&InstallEntry> for InventoryExportRow {
    fn from(entry: &InstallEntry) -> Self {
        Self {
            stable_id: entry.stable_id.clone(),
            display_name: entry.display_name.clone(),
            version: entry.version.clone().unwrap_or_default(),
            publisher: entry.publisher.clone().unwrap_or_default(),
            install_location: entry.install_location.clone().unwrap_or_default(),
            uninstall_command: entry.uninstall_command.clone().unwrap_or_default(),
            registry_key: entry.registry_key.clone().unwrap_or_default(),
            product_id: entry.product_id.clone().unwrap_or_default(),
            account_scope: format!("{:?}", entry.account_scope),
            kind: format!("{:?}", entry.kind),
            size_bytes: entry.size_bytes,
            hidden: entry.hidden,
            system_component: entry.system_component,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum WildcardToken {
    Literal(char),
    AnySingle,
    AnyMany,
}

fn wildcard_tokens(pattern: &str) -> Vec<WildcardToken> {
    let mut tokens = Vec::new();
    let mut escaped = false;
    for character in pattern.chars() {
        if escaped {
            tokens.push(WildcardToken::Literal(character));
            escaped = false;
        } else if character == '\\' {
            escaped = true;
        } else if character == '*' {
            tokens.push(WildcardToken::AnyMany);
        } else if character == '?' {
            tokens.push(WildcardToken::AnySingle);
        } else {
            tokens.push(WildcardToken::Literal(character));
        }
    }
    if escaped {
        tokens.push(WildcardToken::Literal('\\'));
    }
    tokens
}
pub fn wildcard_matches(pattern: &str, text: &str) -> bool {
    let text = text.to_lowercase().chars().collect::<Vec<_>>();
    let pattern_tokens = wildcard_tokens(&pattern.to_lowercase());
    // One row rather than a pattern × metadata matrix: long registry values
    // must not multiply memory use by the length of a user-supplied pattern.
    let mut matches = vec![false; text.len() + 1];
    matches[0] = true;
    for token in pattern_tokens {
        let mut previous = matches[0];
        matches[0] &= token == WildcardToken::AnyMany;
        for (index, character) in text.iter().enumerate() {
            let above = matches[index + 1];
            matches[index + 1] = match token {
                WildcardToken::AnyMany => above || matches[index],
                WildcardToken::AnySingle => previous,
                WildcardToken::Literal(expected) => previous && expected == *character,
            };
            previous = above;
        }
    }
    matches[text.len()]
}

pub fn inventory_rows(entries: &[InstallEntry]) -> Vec<InventoryExportRow> {
    entries.iter().map(InventoryExportRow::from).collect()
}

pub fn export_inventory(rows: &[InventoryExportRow], format: InventoryExportFormat) -> String {
    let values = rows.iter().map(row_values).collect::<Vec<_>>();
    export_table(&HEADERS, &values, format)
}

/// Keep the normal 13-column contract unchanged. Including the remaining
/// source fields can disclose an account SID and a silent command line, so
/// this is only used after explicit opt-in.
pub fn export_inventory_details(entries: &[InstallEntry], format: InventoryExportFormat) -> String {
    let mut headers = HEADERS.to_vec();
    headers.extend(["Registry View", "Quiet Uninstall Command", "Owner SID"]);
    let values = entries
        .iter()
        .map(|entry| {
            let mut row = row_values(&InventoryExportRow::from(entry));
            row.extend([
                entry
                    .registry_view
                    .as_ref()
                    .map(|view| format!("{view:?}"))
                    .unwrap_or_default(),
                entry.quiet_uninstall_command.clone().unwrap_or_default(),
                entry.owner_sid.clone().unwrap_or_default(),
            ]);
            row
        })
        .collect::<Vec<_>>();
    export_table(&headers, &values, format)
}

/// Export the complete list metadata, never the trace payload or icon bytes.
/// Retain the original column order for existing consumers.
pub fn export_trace_list(logs: &[TraceLogSummary], format: InventoryExportFormat) -> String {
    let headers = [
        "Log ID",
        "Display Name",
        "Product ID",
        "Version",
        "Created Epoch Seconds",
        "Record Count",
        "Automatic Records",
        "Review Records",
        "Blocked Records",
        "Architecture",
        "Has Icon",
    ];
    let rows = logs
        .iter()
        .map(|log| {
            vec![
                log.log_id.clone(),
                log.display_name.clone(),
                log.product_id.clone().unwrap_or_default(),
                log.version.clone().unwrap_or_default(),
                log.created_epoch_seconds.to_string(),
                log.record_count.to_string(),
                log.automatic_records.to_string(),
                log.review_records.to_string(),
                log.blocked_records.to_string(),
                format!("{:?}", log.architecture),
                log.has_icon.to_string(),
            ]
        })
        .collect::<Vec<_>>();
    export_table(&headers, &rows, format)
}

/// Stage beside the selected destination. A second export to an existing
/// path must not truncate the first report, a live trace, or unrelated data.
pub fn write_new_report(path: &std::path::Path, contents: &str) -> std::io::Result<()> {
    use std::io::Write as _;
    let parent = path.parent().ok_or(std::io::ErrorKind::InvalidInput)?;
    let mut report = tempfile::NamedTempFile::new_in(parent)?;
    report.write_all(contents.as_bytes())?;
    report.as_file().sync_all()?;
    report
        .persist_noclobber(path)
        .map_err(|error| error.error)?;
    Ok(())
}

pub fn export_table(
    headers: &[&str],
    rows: &[Vec<String>],
    format: InventoryExportFormat,
) -> String {
    match format {
        InventoryExportFormat::Txt => table_txt(headers, rows),
        InventoryExportFormat::Html => table_html(headers, rows),
        InventoryExportFormat::Xls => table_xls(headers, rows),
        InventoryExportFormat::Csv => table_csv(headers, rows),
    }
}

const HEADERS: [&str; 13] = [
    "Stable ID",
    "Display Name",
    "Version",
    "Publisher",
    "Install Location",
    "Uninstall Command",
    "Registry Key",
    "Product ID",
    "Account Scope",
    "Kind",
    "Size Bytes",
    "Hidden",
    "System Component",
];

fn row_values(row: &InventoryExportRow) -> Vec<String> {
    vec![
        row.stable_id.clone(),
        row.display_name.clone(),
        row.version.clone(),
        row.publisher.clone(),
        row.install_location.clone(),
        row.uninstall_command.clone(),
        row.registry_key.clone(),
        row.product_id.clone(),
        row.account_scope.clone(),
        row.kind.clone(),
        row.size_bytes
            .map(|size| size.to_string())
            .unwrap_or_default(),
        row.hidden.to_string(),
        row.system_component.to_string(),
    ]
}

fn csv_field(value: &str) -> String {
    // RFC 4180 minimal quoting: quote when the field carries a comma, quote,
    // or line break; embedded quotes double.
    if value.contains(',') || value.contains('"') || value.contains('\n') || value.contains('\r') {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_string()
    }
}

fn table_csv(headers: &[&str], rows: &[Vec<String>]) -> String {
    let mut output = headers
        .iter()
        .map(|header| csv_field(&formula_safe(header)))
        .collect::<Vec<_>>()
        .join(",");
    output.push('\n');
    for row in rows {
        output += &row
            .iter()
            .map(|value| csv_field(&formula_safe(value)))
            .collect::<Vec<_>>()
            .join(",");
        output.push('\n');
    }
    output
}

fn table_txt(headers: &[&str], rows: &[Vec<String>]) -> String {
    let mut output = headers.join("\t") + "\n";
    for row in rows {
        output.push_str(
            &row.iter()
                .map(|value| sanitize_text_cell(value))
                .collect::<Vec<_>>()
                .join("\t"),
        );
        output.push('\n');
    }
    output
}

fn table_html(headers: &[&str], rows: &[Vec<String>]) -> String {
    let mut output = String::from(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>WCleaner inventory</title></head><body><table><thead><tr>",
    );
    for header in headers {
        output.push_str(&format!("<th>{}</th>", escape_html(header)));
    }
    output.push_str("</tr></thead><tbody>");
    for row in rows {
        output.push_str("<tr>");
        for value in row {
            output.push_str(&format!("<td>{}</td>", escape_html(value)));
        }
        output.push_str("</tr>");
    }
    output.push_str("</tbody></table></body></html>");
    output
}

fn table_xls(headers: &[&str], rows: &[Vec<String>]) -> String {
    let mut output = String::from(
        r#"<?xml version="1.0"?><?mso-application progid="Excel.Sheet"?><Workbook xmlns="urn:schemas-microsoft-com:office:spreadsheet" xmlns:ss="urn:schemas-microsoft-com:office:spreadsheet"><Worksheet ss:Name="Inventory"><Table>"#,
    );
    output.push_str("<Row>");
    for header in headers {
        output.push_str(&spreadsheet_cell(header));
    }
    output.push_str("</Row>");
    for row in rows {
        output.push_str("<Row>");
        for value in row {
            output.push_str(&spreadsheet_cell(value));
        }
        output.push_str("</Row>");
    }
    output.push_str("</Table></Worksheet></Workbook>");
    output
}

fn spreadsheet_cell(value: &str) -> String {
    // String-typed SpreadsheetML data, not a formula. XML 1.0 cannot
    // represent most C0 controls (even via character references).
    let xml_text = formula_safe(value).replace(
        |c: char| matches!(c, '\0'..='\u{8}' | '\u{b}' | '\u{c}' | '\u{e}'..='\u{1f}' | '\u{fffe}' | '\u{ffff}'),
        "\u{fffd}",
    );
    format!(
        "<Cell><Data ss:Type=\"String\">{}</Data></Cell>",
        escape_html(&xml_text)
    )
}

fn formula_safe(value: &str) -> std::borrow::Cow<'_, str> {
    // Look through importer-trimmable prefixes, but do not trim the actual
    // value: leading spaces and literal signs belong to the original data.
    let start =
        value.trim_start_matches(|c: char| c.is_whitespace() || c.is_control() || c == '\u{feff}');
    if start.starts_with(['=', '+', '-', '@', '＝', '＋', '－', '＠']) {
        format!("'{value}").into()
    } else {
        value.into()
    }
}

pub fn sanitize_text_cell(value: &str) -> String {
    value
        .chars()
        .map(|character| match character {
            '\t' | '\r' | '\n' => ' ',
            character if character.is_control() => ' ',
            character => character,
        })
        .collect()
}

fn escape_html(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcard_matching_is_case_insensitive_and_supports_star_question() {
        assert!(wildcard_matches("*fire?ox*", "C:\\Firefox"));
        assert!(wildcard_matches("fixture", "FIXTURE"));
        assert!(!wildcard_matches("fixture", "other"));
        assert!(wildcard_matches("*", ""));
    }

    #[test]
    fn wildcard_matching_supports_unicode_and_escaped_literals() {
        assert!(wildcard_matches("micro*", "Microsoft Edge"));
        assert!(wildcard_matches("????", "éåøü"));
        assert!(wildcard_matches(r"literal\*", "literal*"));
        assert!(wildcard_matches(r"literal\?", "literal?"));
        assert!(wildcard_matches(r"literal\\", "literal\\"));
        assert!(!wildcard_matches(r"literal\*", "literalx"));
    }

    #[test]
    fn exports_escape_html_controls_and_spreadsheet_formulas() {
        let row = InventoryExportRow {
            stable_id: "stable-test".into(),
            display_name: "=cmd()\n<unicode-ー>".into(),
            version: "1.0".into(),
            publisher: "A&B".into(),
            install_location: String::new(),
            uninstall_command: String::new(),
            registry_key: String::new(),
            product_id: String::new(),
            account_scope: "Machine".into(),
            kind: "Exe".into(),
            size_bytes: Some(42),
            hidden: false,
            system_component: false,
        };
        let html = export_inventory(std::slice::from_ref(&row), InventoryExportFormat::Html);
        assert!(html.contains("&lt;unicode-ー&gt;"));
        assert!(html.contains("A&amp;B"));
        let xls = export_inventory(std::slice::from_ref(&row), InventoryExportFormat::Xls);
        assert!(xls.contains("&#39;=cmd()"));
        let txt = export_inventory(&[row], InventoryExportFormat::Txt);
        assert!(!txt.contains("\n<unicode"));
        assert!(txt.contains("unicode-ー"));
    }
    #[test]
    fn generic_table_export_uses_same_escaping_rules() {
        let rows = vec![vec![
            "=name
unicode-ー"
                .into(),
            "A&B".into(),
        ]];
        let txt = export_table(&["Name", "Publisher"], &rows, InventoryExportFormat::Txt);
        assert!(txt.contains("=name unicode-ー"));
        let html = export_table(&["Name", "Publisher"], &rows, InventoryExportFormat::Html);
        assert!(html.contains("A&amp;B"));
        let xls = export_table(&["Name", "Publisher"], &rows, InventoryExportFormat::Xls);
        assert!(xls.contains("&#39;=name"));
    }
}
