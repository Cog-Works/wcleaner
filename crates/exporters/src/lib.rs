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
/// A parsed case-insensitive wildcard pattern (`*`, `?`, `\` escapes).
/// Parse once and reuse across a scan instead of re-tokenizing per candidate.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WildcardPattern {
    tokens: Vec<WildcardToken>,
}

impl WildcardPattern {
    pub fn parse(pattern: &str) -> Self {
        let mut tokens = Vec::new();
        for token in wildcard_tokens(&pattern.to_lowercase()) {
            if token == WildcardToken::AnyMany && tokens.last() == Some(&WildcardToken::AnyMany) {
                continue;
            }
            tokens.push(token);
        }
        Self { tokens }
    }

    pub fn matches(&self, text: &str) -> bool {
        let lower = text.to_lowercase();
        let has_wildcards = self
            .tokens
            .iter()
            .any(|token| matches!(token, WildcardToken::AnyMany | WildcardToken::AnySingle));
        if !has_wildcards {
            return self.tokens.len() == lower.chars().count()
                && self.tokens.iter().zip(lower.chars()).all(|(token, character)| {
                    matches!(token, WildcardToken::Literal(expected) if *expected == character)
                });
        }
        let star_count = self
            .tokens
            .iter()
            .filter(|token| matches!(token, WildcardToken::AnyMany))
            .count();
        let has_single = self
            .tokens
            .iter()
            .any(|token| matches!(token, WildcardToken::AnySingle));
        if star_count == 1 && !has_single {
            let star = self
                .tokens
                .iter()
                .position(|token| matches!(token, WildcardToken::AnyMany))
                .unwrap_or(0);
            let prefix = &self.tokens[..star];
            let suffix = &self.tokens[star + 1..];
            if lower.chars().count() < prefix.len() + suffix.len() {
                return false;
            }
            let mut chars = lower.chars();
            for token in prefix {
                let WildcardToken::Literal(expected) = token else {
                    return false;
                };
                if chars.next() != Some(*expected) {
                    return false;
                }
            }
            let mut chars = lower.chars().rev();
            for token in suffix.iter().rev() {
                let WildcardToken::Literal(expected) = token else {
                    return false;
                };
                if chars.next() != Some(*expected) {
                    return false;
                }
            }
            return true;
        }
        // Greedy backtracking matcher: no DP row allocation per candidate.
        let text_chars = lower.chars().collect::<Vec<_>>();
        let mut text_index = 0usize;
        let mut token_index = 0usize;
        let mut star_token: Option<usize> = None;
        let mut star_text = 0usize;
        while text_index < text_chars.len() {
            if token_index < self.tokens.len() {
                match &self.tokens[token_index] {
                    WildcardToken::AnyMany => {
                        star_token = Some(token_index);
                        star_text = text_index;
                        token_index += 1;
                        continue;
                    }
                    WildcardToken::AnySingle => {
                        text_index += 1;
                        token_index += 1;
                        continue;
                    }
                    WildcardToken::Literal(expected) if *expected == text_chars[text_index] => {
                        text_index += 1;
                        token_index += 1;
                        continue;
                    }
                    WildcardToken::Literal(_) => {}
                }
            }
            if let Some(star) = star_token {
                star_text += 1;
                text_index = star_text;
                token_index = star + 1;
            } else {
                return false;
            }
        }
        while token_index < self.tokens.len() && self.tokens[token_index] == WildcardToken::AnyMany
        {
            token_index += 1;
        }
        token_index == self.tokens.len()
    }
}

pub fn wildcard_matches(pattern: &str, text: &str) -> bool {
    WildcardPattern::parse(pattern).matches(text)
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

fn push_csv_field(output: &mut String, value: &str) {
    let safe = formula_safe(value);
    let needs_quotes =
        safe.contains(',') || safe.contains('"') || safe.contains('\n') || safe.contains('\r');
    if needs_quotes {
        output.push('"');
        for character in safe.chars() {
            if character == '"' {
                output.push('"');
            }
            output.push(character);
        }
        output.push('"');
    } else {
        output.push_str(&safe);
    }
}

fn push_sanitized_text_cell(output: &mut String, value: &str) {
    for character in value.chars() {
        output.push(match character {
            '\t' | '\r' | '\n' => ' ',
            character if character.is_control() => ' ',
            character => character,
        });
    }
}

fn table_csv(headers: &[&str], rows: &[Vec<String>]) -> String {
    let mut output = String::new();
    for (index, header) in headers.iter().enumerate() {
        if index > 0 {
            output.push(',');
        }
        push_csv_field(&mut output, header);
    }
    output.push('\n');
    for row in rows {
        for (index, value) in row.iter().enumerate() {
            if index > 0 {
                output.push(',');
            }
            push_csv_field(&mut output, value);
        }
        output.push('\n');
    }
    output
}

fn table_txt(headers: &[&str], rows: &[Vec<String>]) -> String {
    let mut output = headers.join("\t");
    output.push('\n');
    for row in rows {
        for (index, value) in row.iter().enumerate() {
            if index > 0 {
                output.push('\t');
            }
            push_sanitized_text_cell(&mut output, value);
        }
        output.push('\n');
    }
    output
}

fn push_escaped_html_char(output: &mut String, character: char) {
    match character {
        '&' => output.push_str("&amp;"),
        '<' => output.push_str("&lt;"),
        '>' => output.push_str("&gt;"),
        '"' => output.push_str("&quot;"),
        '\'' => output.push_str("&#39;"),
        other => output.push(other),
    }
}

fn push_escaped_html(output: &mut String, value: &str) {
    for character in value.chars() {
        push_escaped_html_char(output, character);
    }
}

fn table_html(headers: &[&str], rows: &[Vec<String>]) -> String {
    let mut output = String::from(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>WCleaner inventory</title></head><body><table><thead><tr>",
    );
    for header in headers {
        output.push_str("<th>");
        push_escaped_html(&mut output, header);
        output.push_str("</th>");
    }
    output.push_str("</tr></thead><tbody>");
    for row in rows {
        output.push_str("<tr>");
        for value in row {
            output.push_str("<td>");
            push_escaped_html(&mut output, value);
            output.push_str("</td>");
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
        push_spreadsheet_cell(&mut output, header);
    }
    output.push_str("</Row>");
    for row in rows {
        output.push_str("<Row>");
        for value in row {
            push_spreadsheet_cell(&mut output, value);
        }
        output.push_str("</Row>");
    }
    output.push_str("</Table></Worksheet></Workbook>");
    output
}

fn push_spreadsheet_cell(output: &mut String, value: &str) {
    // String-typed SpreadsheetML data, not a formula. XML 1.0 cannot
    // represent most C0 controls (even via character references).
    output.push_str("<Cell><Data ss:Type=\"String\">");
    let safe = formula_safe(value);
    for character in safe.chars() {
        if matches!(
            character,
            '\0'..='\u{8}' | '\u{b}' | '\u{c}' | '\u{e}'..='\u{1f}' | '\u{fffe}' | '\u{ffff}'
        ) {
            output.push('\u{fffd}');
        } else {
            push_escaped_html_char(output, character);
        }
    }
    output.push_str("</Data></Cell>");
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
