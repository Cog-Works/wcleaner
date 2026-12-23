pub mod inventory_json;
pub mod list;

pub use inventory_json::*;

use std::borrow::Cow;
use std::io::{self, Write};
use std::path::Path;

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

fn render_string(write: impl FnOnce(&mut Vec<u8>) -> io::Result<()>) -> String {
    let mut bytes = Vec::new();
    write(&mut bytes).expect("writing tabular output to memory cannot fail");
    String::from_utf8(bytes).expect("tabular export output is valid UTF-8")
}

fn borrowed_option<'a>(value: Option<&'a str>) -> Cow<'a, str> {
    match value {
        Some(value) => Cow::Borrowed(value),
        None => Cow::Borrowed(""),
    }
}

fn bool_cell<'a>(value: bool) -> Cow<'a, str> {
    Cow::Borrowed(if value { "true" } else { "false" })
}

fn inventory_row_cells(row: &InventoryExportRow) -> [Cow<'_, str>; 13] {
    [
        Cow::Borrowed(row.stable_id.as_str()),
        Cow::Borrowed(row.display_name.as_str()),
        Cow::Borrowed(row.version.as_str()),
        Cow::Borrowed(row.publisher.as_str()),
        Cow::Borrowed(row.install_location.as_str()),
        Cow::Borrowed(row.uninstall_command.as_str()),
        Cow::Borrowed(row.registry_key.as_str()),
        Cow::Borrowed(row.product_id.as_str()),
        Cow::Borrowed(row.account_scope.as_str()),
        Cow::Borrowed(row.kind.as_str()),
        row.size_bytes
            .map_or(Cow::Borrowed(""), |size| Cow::Owned(size.to_string())),
        bool_cell(row.hidden),
        bool_cell(row.system_component),
    ]
}

fn entry_row_cells(entry: &InstallEntry) -> [Cow<'_, str>; 13] {
    [
        Cow::Borrowed(entry.stable_id.as_str()),
        Cow::Borrowed(entry.display_name.as_str()),
        borrowed_option(entry.version.as_deref()),
        borrowed_option(entry.publisher.as_deref()),
        borrowed_option(entry.install_location.as_deref()),
        borrowed_option(entry.uninstall_command.as_deref()),
        borrowed_option(entry.registry_key.as_deref()),
        borrowed_option(entry.product_id.as_deref()),
        Cow::Owned(format!("{:?}", entry.account_scope)),
        Cow::Owned(format!("{:?}", entry.kind)),
        entry
            .size_bytes
            .map_or(Cow::Borrowed(""), |size| Cow::Owned(size.to_string())),
        bool_cell(entry.hidden),
        bool_cell(entry.system_component),
    ]
}

fn entry_detail_cells(entry: &InstallEntry) -> Vec<Cow<'_, str>> {
    let mut cells = Vec::with_capacity(16);
    cells.extend(entry_row_cells(entry));
    cells.push(match entry.registry_view.as_ref() {
        Some(view) => Cow::Owned(format!("{view:?}")),
        None => Cow::Borrowed(""),
    });
    cells.push(borrowed_option(entry.quiet_uninstall_command.as_deref()));
    cells.push(borrowed_option(entry.owner_sid.as_deref()));
    cells
}

fn trace_cells(log: &TraceLogSummary) -> [Cow<'_, str>; 11] {
    [
        Cow::Borrowed(log.log_id.as_str()),
        Cow::Borrowed(log.display_name.as_str()),
        borrowed_option(log.product_id.as_deref()),
        borrowed_option(log.version.as_deref()),
        Cow::Owned(log.created_epoch_seconds.to_string()),
        Cow::Owned(log.record_count.to_string()),
        Cow::Owned(log.automatic_records.to_string()),
        Cow::Owned(log.review_records.to_string()),
        Cow::Owned(log.blocked_records.to_string()),
        Cow::Owned(format!("{:?}", log.architecture)),
        bool_cell(log.has_icon),
    ]
}

pub fn export_inventory(rows: &[InventoryExportRow], format: InventoryExportFormat) -> String {
    render_string(|writer| write_inventory(writer, rows, format))
}

/// Stream the normal 13-column inventory table without assembling the report
/// or cloning row fields.
pub fn write_inventory<'a, W, I>(
    writer: &mut W,
    rows: I,
    format: InventoryExportFormat,
) -> io::Result<()>
where
    W: Write + ?Sized,
    I: IntoIterator<Item = &'a InventoryExportRow>,
{
    write_table(
        writer,
        &HEADERS,
        rows.into_iter().map(inventory_row_cells),
        format,
    )
}

pub fn write_inventory_report<'a, I>(
    path: &Path,
    rows: I,
    format: InventoryExportFormat,
) -> io::Result<()>
where
    I: IntoIterator<Item = &'a InventoryExportRow>,
{
    write_new_report_with(path, move |writer| write_inventory(writer, rows, format))
}

pub fn export_inventory_entries(entries: &[InstallEntry], format: InventoryExportFormat) -> String {
    render_string(|writer| write_inventory_entries(writer, entries, format))
}

/// Stream the normal inventory table directly from borrowed installation
/// entries.
pub fn write_inventory_entries<'a, W, I>(
    writer: &mut W,
    entries: I,
    format: InventoryExportFormat,
) -> io::Result<()>
where
    W: Write + ?Sized,
    I: IntoIterator<Item = &'a InstallEntry>,
{
    write_table(
        writer,
        &HEADERS,
        entries.into_iter().map(entry_row_cells),
        format,
    )
}

pub fn write_inventory_entries_report<'a, I>(
    path: &Path,
    entries: I,
    format: InventoryExportFormat,
) -> io::Result<()>
where
    I: IntoIterator<Item = &'a InstallEntry>,
{
    write_new_report_with(path, move |writer| {
        write_inventory_entries(writer, entries, format)
    })
}

/// Keep the normal 13-column contract unchanged. Including the remaining
/// source fields can disclose an account SID and a silent command line, so
/// this is only used after explicit opt-in.
pub fn export_inventory_details(entries: &[InstallEntry], format: InventoryExportFormat) -> String {
    render_string(|writer| write_inventory_details(writer, entries, format))
}

/// Stream the opt-in details table directly from borrowed installation
/// entries.
pub fn write_inventory_details<'a, W, I>(
    writer: &mut W,
    entries: I,
    format: InventoryExportFormat,
) -> io::Result<()>
where
    W: Write + ?Sized,
    I: IntoIterator<Item = &'a InstallEntry>,
{
    write_table(
        writer,
        &DETAIL_HEADERS,
        entries.into_iter().map(entry_detail_cells),
        format,
    )
}

pub fn write_inventory_details_report<'a, I>(
    path: &Path,
    entries: I,
    format: InventoryExportFormat,
) -> io::Result<()>
where
    I: IntoIterator<Item = &'a InstallEntry>,
{
    write_new_report_with(path, move |writer| {
        write_inventory_details(writer, entries, format)
    })
}

/// Export the complete list metadata, never the trace payload or icon bytes.
/// Retain the original column order for existing consumers.
pub fn export_trace_list(logs: &[TraceLogSummary], format: InventoryExportFormat) -> String {
    render_string(|writer| write_trace_list(writer, logs, format))
}

/// Stream trace list metadata directly from borrowed summaries.
pub fn write_trace_list<'a, W, I>(
    writer: &mut W,
    logs: I,
    format: InventoryExportFormat,
) -> io::Result<()>
where
    W: Write + ?Sized,
    I: IntoIterator<Item = &'a TraceLogSummary>,
{
    write_table(
        writer,
        &TRACE_HEADERS,
        logs.into_iter().map(trace_cells),
        format,
    )
}

pub fn write_trace_list_report<'a, I>(
    path: &Path,
    logs: I,
    format: InventoryExportFormat,
) -> io::Result<()>
where
    I: IntoIterator<Item = &'a TraceLogSummary>,
{
    write_new_report_with(path, move |writer| write_trace_list(writer, logs, format))
}

/// Stage beside the selected destination. A second export to an existing
/// path must not truncate the first report, a live trace, or unrelated data.
pub fn write_new_report(path: &Path, contents: &str) -> io::Result<()> {
    write_new_report_with(path, |writer| writer.write_all(contents.as_bytes()))
}

/// Stream report contents into a staged sibling file and publish only when
/// the destination still does not exist. `write` receives buffered output.
pub fn write_new_report_with<F>(path: &Path, write: F) -> io::Result<()>
where
    F: FnOnce(&mut dyn Write) -> io::Result<()>,
{
    if path.file_name().is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "report path requires a filename",
        ));
    }
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut report = tempfile::NamedTempFile::new_in(parent)?;
    {
        let mut buffered = io::BufWriter::new(report.as_file_mut());
        write(&mut buffered)?;
        buffered.flush()?;
    }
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
    render_string(|writer| {
        write_table(
            writer,
            headers,
            rows.iter().map(|row| row.iter().map(String::as_str)),
            format,
        )
    })
}

/// Stream a generic table with the same escaping and bytes as `export_table`.
pub fn write_table<W, I, R, C>(
    writer: &mut W,
    headers: &[&str],
    rows: I,
    format: InventoryExportFormat,
) -> io::Result<()>
where
    W: Write + ?Sized,
    I: IntoIterator<Item = R>,
    R: IntoIterator<Item = C>,
    C: AsRef<str>,
{
    let mut scratch = String::new();
    match format {
        InventoryExportFormat::Txt => write_table_txt(writer, headers, rows, &mut scratch),
        InventoryExportFormat::Html => write_table_html(writer, headers, rows, &mut scratch),
        InventoryExportFormat::Xls => write_table_xls(writer, headers, rows, &mut scratch),
        InventoryExportFormat::Csv => write_table_csv(writer, headers, rows, &mut scratch),
    }
}

pub fn write_table_report<I, R, C>(
    path: &Path,
    headers: &[&str],
    rows: I,
    format: InventoryExportFormat,
) -> io::Result<()>
where
    I: IntoIterator<Item = R>,
    R: IntoIterator<Item = C>,
    C: AsRef<str>,
{
    write_new_report_with(path, move |writer| {
        write_table(writer, headers, rows, format)
    })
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

const DETAIL_HEADERS: [&str; 16] = [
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
    "Registry View",
    "Quiet Uninstall Command",
    "Owner SID",
];

const TRACE_HEADERS: [&str; 11] = [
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

const HTML_PREFIX: &str = "<!doctype html><html><head><meta charset=\"utf-8\"><title>WCleaner inventory</title></head><body><table><thead><tr>";
const HTML_HEADER_SUFFIX: &str = "</tr></thead><tbody>";
const HTML_SUFFIX: &str = "</tbody></table></body></html>";
const XLS_PREFIX: &str = r#"<?xml version="1.0"?><?mso-application progid="Excel.Sheet"?><Workbook xmlns="urn:schemas-microsoft-com:office:spreadsheet" xmlns:ss="urn:schemas-microsoft-com:office:spreadsheet"><Worksheet ss:Name="Inventory"><Table>"#;
const XLS_SUFFIX: &str = "</Table></Worksheet></Workbook>";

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
    let mut sanitized = String::with_capacity(value.len());
    push_sanitized_text_cell(&mut sanitized, value);
    sanitized
}

fn write_table_csv<W, I, R, C>(
    writer: &mut W,
    headers: &[&str],
    rows: I,
    scratch: &mut String,
) -> io::Result<()>
where
    W: Write + ?Sized,
    I: IntoIterator<Item = R>,
    R: IntoIterator<Item = C>,
    C: AsRef<str>,
{
    for (index, header) in headers.iter().enumerate() {
        if index != 0 {
            writer.write_all(b",")?;
        }
        scratch.clear();
        push_csv_field(scratch, header);
        writer.write_all(scratch.as_bytes())?;
    }
    writer.write_all(b"\n")?;
    for row in rows {
        for (index, cell) in row.into_iter().enumerate() {
            if index != 0 {
                writer.write_all(b",")?;
            }
            scratch.clear();
            push_csv_field(scratch, cell.as_ref());
            writer.write_all(scratch.as_bytes())?;
        }
        writer.write_all(b"\n")?;
    }
    Ok(())
}

fn write_table_txt<W, I, R, C>(
    writer: &mut W,
    headers: &[&str],
    rows: I,
    scratch: &mut String,
) -> io::Result<()>
where
    W: Write + ?Sized,
    I: IntoIterator<Item = R>,
    R: IntoIterator<Item = C>,
    C: AsRef<str>,
{
    for (index, header) in headers.iter().enumerate() {
        if index != 0 {
            writer.write_all(b"\t")?;
        }
        writer.write_all(header.as_bytes())?;
    }
    writer.write_all(b"\n")?;
    for row in rows {
        for (index, cell) in row.into_iter().enumerate() {
            if index != 0 {
                writer.write_all(b"\t")?;
            }
            scratch.clear();
            push_sanitized_text_cell(scratch, cell.as_ref());
            writer.write_all(scratch.as_bytes())?;
        }
        writer.write_all(b"\n")?;
    }
    Ok(())
}

fn write_table_html<W, I, R, C>(
    writer: &mut W,
    headers: &[&str],
    rows: I,
    scratch: &mut String,
) -> io::Result<()>
where
    W: Write + ?Sized,
    I: IntoIterator<Item = R>,
    R: IntoIterator<Item = C>,
    C: AsRef<str>,
{
    writer.write_all(HTML_PREFIX.as_bytes())?;
    for header in headers {
        writer.write_all(b"<th>")?;
        scratch.clear();
        push_escaped_html(scratch, header);
        writer.write_all(scratch.as_bytes())?;
        writer.write_all(b"</th>")?;
    }
    writer.write_all(HTML_HEADER_SUFFIX.as_bytes())?;
    for row in rows {
        writer.write_all(b"<tr>")?;
        for cell in row {
            writer.write_all(b"<td>")?;
            scratch.clear();
            push_escaped_html(scratch, cell.as_ref());
            writer.write_all(scratch.as_bytes())?;
            writer.write_all(b"</td>")?;
        }
        writer.write_all(b"</tr>")?;
    }
    writer.write_all(HTML_SUFFIX.as_bytes())?;
    Ok(())
}

fn write_table_xls<W, I, R, C>(
    writer: &mut W,
    headers: &[&str],
    rows: I,
    scratch: &mut String,
) -> io::Result<()>
where
    W: Write + ?Sized,
    I: IntoIterator<Item = R>,
    R: IntoIterator<Item = C>,
    C: AsRef<str>,
{
    writer.write_all(XLS_PREFIX.as_bytes())?;
    writer.write_all(b"<Row>")?;
    for header in headers {
        scratch.clear();
        push_spreadsheet_cell(scratch, header);
        writer.write_all(scratch.as_bytes())?;
    }
    writer.write_all(b"</Row>")?;
    for row in rows {
        writer.write_all(b"<Row>")?;
        for cell in row {
            scratch.clear();
            push_spreadsheet_cell(scratch, cell.as_ref());
            writer.write_all(scratch.as_bytes())?;
        }
        writer.write_all(b"</Row>")?;
    }
    writer.write_all(XLS_SUFFIX.as_bytes())?;
    Ok(())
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

    fn sample_table_rows() -> Vec<Vec<String>> {
        vec![
            vec![
                "=SUM(A1)\n<tag> & \"q\" 's'".into(),
                "π\u{0}\u{1}\u{8}\u{fffe}\u{ffff}ー".into(),
                "  +1".into(),
                "a,b".into(),
                "=cmd()".into(),
            ],
            vec![
                "plain".into(),
                "".into(),
                "line\r\nbreak".into(),
                "\u{feff}@x".into(),
                "t\tab".into(),
            ],
        ]
    }

    #[test]
    fn streaming_table_matches_string_export_byte_for_byte() {
        let rows = sample_table_rows();
        let headers = ["Name", "Data", "Formula", "Csv,Header", "=Header"];
        for format in [
            InventoryExportFormat::Txt,
            InventoryExportFormat::Html,
            InventoryExportFormat::Xls,
            InventoryExportFormat::Csv,
        ] {
            let expected = export_table(&headers, &rows, format);
            let mut streamed = Vec::new();
            write_table(
                &mut streamed,
                &headers,
                rows.iter().map(|row| row.iter().map(String::as_str)),
                format,
            )
            .unwrap();
            assert_eq!(String::from_utf8(streamed).unwrap(), expected, "{format:?}");
        }
    }

    #[test]
    fn streaming_large_unicode_reports_match_byte_for_byte() {
        let long = "演示-π-".repeat(8);
        let long = long.as_str();
        let headers = ["Id", "Long", "Formula", "Xml", "Csv"];
        let make_rows = move || {
            (0..10_000).map(move |index| {
                [
                    index.to_string(),
                    format!("{long}{index}"),
                    if index % 3 == 0 {
                        format!("=cmd({index})")
                    } else {
                        format!("+{index}")
                    },
                    "x\u{0}y".into(),
                    format!("a,\"b\"\n{index}"),
                ]
            })
        };
        for format in [
            InventoryExportFormat::Txt,
            InventoryExportFormat::Html,
            InventoryExportFormat::Xls,
            InventoryExportFormat::Csv,
        ] {
            let matrix = make_rows().map(Vec::from).collect::<Vec<_>>();
            let expected = export_table(&headers, &matrix, format);
            let mut streamed = Vec::new();
            write_table(&mut streamed, &headers, make_rows(), format).unwrap();
            assert_eq!(streamed.len(), expected.len(), "{format:?}");
            assert_eq!(streamed, expected.as_bytes(), "{format:?}");
        }
    }

    #[test]
    fn streaming_inventory_and_trace_reports_match_string_exports() {
        let entry = InstallEntry {
            stable_id: "id-1".into(),
            display_name: "\u{30c7}\u{30e2}\n=x".into(),
            version: Some("1.0".into()),
            publisher: Some("A&B<C>".into()),
            install_location: Some(r"C:\Users\alice".into()),
            uninstall_command: Some("run --x".into()),
            quiet_uninstall_command: Some("quiet".into()),
            registry_key: Some(r"HKCU\Demo".into()),
            product_id: Some("id".into()),
            owner_sid: Some("S-1-5".into()),
            registry_view: Some(wcleaner_core::RegistryView::X86),
            account_scope: wcleaner_core::AccountScope::CurrentUser,
            kind: wcleaner_core::InstallKind::Exe,
            size_bytes: Some(1),
            system_component: true,
            hidden: false,
        };
        let row = InventoryExportRow::from(&entry);
        let log = TraceLogSummary {
            log_id: "id-2".into(),
            display_name: "A < B".into(),
            product_id: Some("id".into()),
            version: Some("1.0".into()),
            created_epoch_seconds: 1,
            architecture: wcleaner_tracing::TraceArchitecture::Arm64,
            record_count: 6,
            automatic_records: 3,
            review_records: 2,
            blocked_records: 1,
            has_icon: true,
        };
        for format in [
            InventoryExportFormat::Txt,
            InventoryExportFormat::Html,
            InventoryExportFormat::Xls,
            InventoryExportFormat::Csv,
        ] {
            let expected = export_inventory(std::slice::from_ref(&row), format);
            let mut streamed = Vec::new();
            write_inventory(&mut streamed, [&row], format).unwrap();
            assert_eq!(streamed, expected.as_bytes(), "rows {format:?}");

            let expected_entries = export_inventory_entries(std::slice::from_ref(&entry), format);
            let mut streamed_entries = Vec::new();
            write_inventory_entries(&mut streamed_entries, [&entry], format).unwrap();
            assert_eq!(
                streamed_entries,
                expected_entries.as_bytes(),
                "entries {format:?}"
            );
            assert_eq!(expected_entries, expected);

            let expected_details = export_inventory_details(std::slice::from_ref(&entry), format);
            let mut streamed_details = Vec::new();
            write_inventory_details(&mut streamed_details, [&entry], format).unwrap();
            assert_eq!(
                streamed_details,
                expected_details.as_bytes(),
                "details {format:?}"
            );

            let expected_traces = export_trace_list(std::slice::from_ref(&log), format);
            let mut streamed_traces = Vec::new();
            write_trace_list(&mut streamed_traces, [&log], format).unwrap();
            assert_eq!(
                streamed_traces,
                expected_traces.as_bytes(),
                "traces {format:?}"
            );
        }
    }

    #[test]
    fn streaming_publication_is_create_only_and_discards_failed_staging() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("report.xls");
        let headers = ["Name"];
        let rows = vec![vec!["<x>".to_string()]];
        write_table_report(&path, &headers, rows.clone(), InventoryExportFormat::Xls).unwrap();
        let original = std::fs::read(&path).unwrap();
        assert!(write_table_report(&path, &headers, rows, InventoryExportFormat::Xls).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), original);
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);

        let failed = directory.path().join("failed.csv");
        let result = write_new_report_with(&failed, |writer| {
            writer.write_all(b"partial")?;
            Err(io::Error::other("simulated write failure"))
        });
        assert!(result.is_err());
        assert!(!failed.exists());
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);
    }

    #[test]
    fn wildcard_matching_keeps_edge_cases_after_tokenizer_optimization() {
        assert!(wildcard_matches("", ""));
        assert!(!wildcard_matches("", "a"));
        assert!(wildcard_matches(r"trailing\\", "trailing\\"));
        assert!(wildcard_matches("a**b", "aZZb"));
        assert!(!wildcard_matches("a**b", "aZZ"));
        assert!(wildcard_matches("*İ*", "i\u{307}"));
        assert!(!wildcard_matches("?", "İ"));
        assert!(wildcard_matches("??", "İ"));
        assert!(wildcard_matches(r"trailing\", "trailing\\"));
    }
}
