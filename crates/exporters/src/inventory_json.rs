//! Inventory JSON contracts.
//!
//! The legacy machine-use document is the exact pretty-printed JSON array of
//! `InstallEntry` values (including paths, uninstall commands and account
//! identifiers). The shareable projection is a separate, versioned document
//! that omits those machine-specific fields and carries explicit warning
//! metadata. Neither export is silent about what it contains.

use serde::Serialize;
use wcleaner_core::{AccountScope, InstallEntry, InstallKind, RegistryView};

pub const SHAREABLE_INVENTORY_JSON_SCHEMA_VERSION: u32 = 1;
pub const SHAREABLE_INVENTORY_JSON_KIND: &str = "wcleaner.inventory.shareable";
pub const MACHINE_INVENTORY_JSON_WARNING: &str = "Machine-use inventory JSON contains full installation entries (paths, uninstall commands, registry locations and account identifiers). It is not minimized; review before sharing.";
pub const SHAREABLE_INVENTORY_JSON_WARNING: &str = "Minimized shareable inventory projection: paths, uninstall commands, registry locations and account identifiers are omitted. Review before sharing; this file is written locally only.";
pub const SHAREABLE_INVENTORY_OMITTED_FIELDS: [&str; 6] = [
    "install_location",
    "uninstall_command",
    "quiet_uninstall_command",
    "registry_key",
    "owner_sid",
    "registry_view",
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InventoryJsonProfile {
    /// Legacy full machine-use JSON: an array of complete `InstallEntry` values.
    MachineUse,
    /// Minimized, versioned shareable projection.
    ShareableProjection,
}

impl InventoryJsonProfile {
    pub fn warning(self) -> &'static str {
        match self {
            Self::MachineUse => MACHINE_INVENTORY_JSON_WARNING,
            Self::ShareableProjection => SHAREABLE_INVENTORY_JSON_WARNING,
        }
    }

    pub fn shareable(self) -> bool {
        matches!(self, Self::ShareableProjection)
    }

    pub fn schema_version(self) -> Option<u32> {
        match self {
            Self::MachineUse => None,
            Self::ShareableProjection => Some(SHAREABLE_INVENTORY_JSON_SCHEMA_VERSION),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InventoryJsonExport {
    pub contents: String,
    pub warning: &'static str,
    pub profile: InventoryJsonProfile,
    pub schema_version: Option<u32>,
}

impl InventoryJsonExport {
    pub fn shareable(&self) -> bool {
        self.profile.shareable()
    }
}

/// One minimized inventory entry. Deliberately excludes installation paths,
/// registry locations, both uninstall commands and account identifiers.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ShareableInventoryEntry {
    pub stable_id: String,
    pub display_name: String,
    pub version: Option<String>,
    pub publisher: Option<String>,
    pub product_id: Option<String>,
    pub account_scope: AccountScope,
    pub kind: InstallKind,
    pub size_bytes: Option<u64>,
    pub hidden: bool,
    pub system_component: bool,
}

impl From<&InstallEntry> for ShareableInventoryEntry {
    fn from(entry: &InstallEntry) -> Self {
        Self {
            stable_id: entry.stable_id.clone(),
            display_name: entry.display_name.clone(),
            version: entry.version.clone(),
            publisher: entry.publisher.clone(),
            product_id: entry.product_id.clone(),
            account_scope: entry.account_scope.clone(),
            kind: entry.kind.clone(),
            size_bytes: entry.size_bytes,
            hidden: entry.hidden,
            system_component: entry.system_component,
        }
    }
}

/// Versioned projection consumed by callers that already own a JSON
/// serializer. `export_inventory_shareable_json` emits the same shape without
/// requiring a JSON dependency here.
pub fn shareable_inventory_projection(entries: &[InstallEntry]) -> Vec<ShareableInventoryEntry> {
    entries.iter().map(ShareableInventoryEntry::from).collect()
}

pub fn inventory_json_export(
    entries: &[InstallEntry],
    profile: InventoryJsonProfile,
) -> InventoryJsonExport {
    let contents = match profile {
        InventoryJsonProfile::MachineUse => export_inventory_machine_json(entries),
        InventoryJsonProfile::ShareableProjection => export_inventory_shareable_json(entries),
    };
    InventoryJsonExport {
        contents,
        warning: profile.warning(),
        profile,
        schema_version: profile.schema_version(),
    }
}

/// Legacy full JSON API: byte-for-byte compatible with
/// `serde_json::to_string_pretty(entries)`.
pub fn export_inventory_machine_json(entries: &[InstallEntry]) -> String {
    let mut output = String::new();
    if entries.is_empty() {
        output.push_str("[]");
        return output;
    }
    output.push_str("[\n");
    for (index, entry) in entries.iter().enumerate() {
        if index != 0 {
            output.push_str(",\n");
        }
        push_machine_entry(&mut output, entry);
    }
    output.push_str("\n]");
    output
}

pub fn export_inventory_machine_json_export(entries: &[InstallEntry]) -> InventoryJsonExport {
    inventory_json_export(entries, InventoryJsonProfile::MachineUse)
}

/// Minimized shareable JSON document with schema version, kind and warning
/// metadata; omits machine-specific fields from every entry.
pub fn export_inventory_shareable_json(entries: &[InstallEntry]) -> String {
    let mut output = String::new();
    output.push_str("{\n  \"schema_version\": ");
    output.push_str(&SHAREABLE_INVENTORY_JSON_SCHEMA_VERSION.to_string());
    output.push_str(",\n  \"kind\": ");
    push_json_string(&mut output, SHAREABLE_INVENTORY_JSON_KIND);
    output.push_str(",\n  \"shareable\": true,\n  \"warning\": ");
    push_json_string(&mut output, SHAREABLE_INVENTORY_JSON_WARNING);
    output.push_str(",\n  \"omitted_fields\": [");
    for (index, field) in SHAREABLE_INVENTORY_OMITTED_FIELDS.iter().enumerate() {
        if index == 0 {
            output.push('\n');
        } else {
            output.push_str(",\n");
        }
        output.push_str("    ");
        push_json_string(&mut output, field);
    }
    output.push_str("\n  ],\n  \"entries\": ");
    if entries.is_empty() {
        output.push_str("[]");
    } else {
        output.push_str("[\n");
        for (index, entry) in entries.iter().enumerate() {
            if index != 0 {
                output.push_str(",\n");
            }
            push_shareable_entry(&mut output, entry);
        }
        output.push_str("\n  ]");
    }
    output.push_str("\n}");
    output
}

pub fn export_inventory_shareable_json_export(entries: &[InstallEntry]) -> InventoryJsonExport {
    inventory_json_export(entries, InventoryJsonProfile::ShareableProjection)
}

fn push_json_string(output: &mut String, value: &str) {
    output.push('"');
    for character in value.chars() {
        match character {
            '"' => output.push_str("\\\""),
            '\\' => output.push_str("\\\\"),
            '\u{08}' => output.push_str("\\b"),
            '\u{0c}' => output.push_str("\\f"),
            '\n' => output.push_str("\\n"),
            '\r' => output.push_str("\\r"),
            '\t' => output.push_str("\\t"),
            character if (character as u32) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(output, "\\u{:04x}", character as u32);
            }
            character => output.push(character),
        }
    }
    output.push('"');
}

fn push_option_json_string(output: &mut String, value: Option<&str>) {
    match value {
        Some(value) => push_json_string(output, value),
        None => output.push_str("null"),
    }
}

fn account_scope_name(scope: &AccountScope) -> &'static str {
    match scope {
        AccountScope::CurrentUser => "CurrentUser",
        AccountScope::AllUsers => "AllUsers",
        AccountScope::Machine => "Machine",
    }
}

fn registry_view_name(view: &RegistryView) -> &'static str {
    match view {
        RegistryView::X64 => "X64",
        RegistryView::X86 => "X86",
    }
}

fn install_kind_name(kind: &InstallKind) -> &'static str {
    match kind {
        InstallKind::Msi => "Msi",
        InstallKind::Exe => "Exe",
        InstallKind::Store => "Store",
        InstallKind::Unknown => "Unknown",
    }
}

fn push_machine_entry(output: &mut String, entry: &InstallEntry) {
    output.push_str("  {\n    \"stable_id\": ");
    push_json_string(output, &entry.stable_id);
    output.push_str(",\n    \"display_name\": ");
    push_json_string(output, &entry.display_name);
    output.push_str(",\n    \"version\": ");
    push_option_json_string(output, entry.version.as_deref());
    output.push_str(",\n    \"publisher\": ");
    push_option_json_string(output, entry.publisher.as_deref());
    output.push_str(",\n    \"install_location\": ");
    push_option_json_string(output, entry.install_location.as_deref());
    output.push_str(",\n    \"uninstall_command\": ");
    push_option_json_string(output, entry.uninstall_command.as_deref());
    output.push_str(",\n    \"quiet_uninstall_command\": ");
    push_option_json_string(output, entry.quiet_uninstall_command.as_deref());
    output.push_str(",\n    \"registry_key\": ");
    push_option_json_string(output, entry.registry_key.as_deref());
    output.push_str(",\n    \"product_id\": ");
    push_option_json_string(output, entry.product_id.as_deref());
    output.push_str(",\n    \"owner_sid\": ");
    push_option_json_string(output, entry.owner_sid.as_deref());
    output.push_str(",\n    \"registry_view\": ");
    match entry.registry_view.as_ref() {
        Some(view) => push_json_string(output, registry_view_name(view)),
        None => output.push_str("null"),
    }
    output.push_str(",\n    \"account_scope\": ");
    push_json_string(output, account_scope_name(&entry.account_scope));
    output.push_str(",\n    \"kind\": ");
    push_json_string(output, install_kind_name(&entry.kind));
    output.push_str(",\n    \"size_bytes\": ");
    match entry.size_bytes {
        Some(size) => output.push_str(&size.to_string()),
        None => output.push_str("null"),
    }
    output.push_str(",\n    \"system_component\": ");
    output.push_str(if entry.system_component {
        "true"
    } else {
        "false"
    });
    output.push_str(",\n    \"hidden\": ");
    output.push_str(if entry.hidden { "true" } else { "false" });
    output.push_str("\n  }");
}

fn push_shareable_entry(output: &mut String, entry: &InstallEntry) {
    output.push_str("    {\n      \"stable_id\": ");
    push_json_string(output, &entry.stable_id);
    output.push_str(",\n      \"display_name\": ");
    push_json_string(output, &entry.display_name);
    output.push_str(",\n      \"version\": ");
    push_option_json_string(output, entry.version.as_deref());
    output.push_str(",\n      \"publisher\": ");
    push_option_json_string(output, entry.publisher.as_deref());
    output.push_str(",\n      \"product_id\": ");
    push_option_json_string(output, entry.product_id.as_deref());
    output.push_str(",\n      \"account_scope\": ");
    push_json_string(output, account_scope_name(&entry.account_scope));
    output.push_str(",\n      \"kind\": ");
    push_json_string(output, install_kind_name(&entry.kind));
    output.push_str(",\n      \"size_bytes\": ");
    match entry.size_bytes {
        Some(size) => output.push_str(&size.to_string()),
        None => output.push_str("null"),
    }
    output.push_str(",\n      \"hidden\": ");
    output.push_str(if entry.hidden { "true" } else { "false" });
    output.push_str(",\n      \"system_component\": ");
    output.push_str(if entry.system_component {
        "true"
    } else {
        "false"
    });
    output.push_str("\n    }");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry() -> InstallEntry {
        InstallEntry {
            stable_id: "id-1".into(),
            display_name: "デモ & \"Editeur\"\nline".into(),
            version: Some("1.0".into()),
            publisher: Some("A < B".into()),
            install_location: Some(r"C:\Users\alice\AppData\Demo".into()),
            uninstall_command: Some("C:\\Program Files\\Demo\\uninstall.exe /S".into()),
            quiet_uninstall_command: Some("msiexec /x {private}".into()),
            registry_key: Some(r"HKCU\Software\Demo\alice".into()),
            product_id: Some("id-demo".into()),
            owner_sid: Some("S-1-5-21-100-200-300-1001".into()),
            registry_view: Some(RegistryView::X86),
            account_scope: AccountScope::CurrentUser,
            kind: InstallKind::Exe,
            size_bytes: Some(1024),
            system_component: false,
            hidden: true,
        }
    }

    #[test]
    fn legacy_machine_json_retains_full_compatibility_fields() {
        let entries = [entry()];
        let json = export_inventory_machine_json(&entries);
        assert_eq!(export_inventory_machine_json(&[]), "[]");
        assert!(json.starts_with("[\n  {\n    \"stable_id\": \"id-1\","));
        assert!(json.contains("\"display_name\": \"デモ & \\\"Editeur\\\"\\nline\""));
        assert!(json.contains("\"install_location\": \"C:\\\\Users\\\\alice\\\\AppData\\\\Demo\""));
        assert!(json.contains("\"quiet_uninstall_command\": \"msiexec /x {private}\""));
        assert!(json.contains("\"owner_sid\": \"S-1-5-21-100-200-300-1001\""));
        assert!(json.contains("\"registry_view\": \"X86\""));
        assert!(json.contains("\"account_scope\": \"CurrentUser\""));
        assert!(json.contains("\"kind\": \"Exe\""));
        assert!(json.contains("\"size_bytes\": 1024"));
        assert!(json.ends_with("\n  }\n]"));
        let export = export_inventory_machine_json_export(&entries);
        assert!(!export.shareable());
        assert_eq!(export.warning, MACHINE_INVENTORY_JSON_WARNING);
        assert_eq!(export.schema_version, None);
    }

    #[test]
    fn shareable_projection_omits_private_fields_and_declares_metadata() {
        let entries = [entry()];
        let json = export_inventory_shareable_json(&entries);
        for canary in [
            "alice",
            "C:\\\\Users",
            "uninstall.exe",
            "msiexec",
            "{private}",
            "HKCU",
            "Software\\\\Demo",
            "S-1-5-21",
        ] {
            assert!(!json.contains(canary), "shareable export leaked {canary}");
        }
        assert!(json.contains("\"schema_version\": 1"));
        assert!(json.contains("\"kind\": \"wcleaner.inventory.shareable\""));
        assert!(json.contains("\"shareable\": true"));
        assert!(json.contains(SHAREABLE_INVENTORY_JSON_WARNING));
        for field in SHAREABLE_INVENTORY_OMITTED_FIELDS {
            assert!(json.contains(&format!("\"{field}\"")));
        }
        for field in [
            "install_location",
            "uninstall_command",
            "quiet_uninstall_command",
            "registry_key",
            "owner_sid",
            "registry_view",
        ] {
            assert_eq!(json.matches(&format!("\"{field}\"")).count(), 1, "{field}");
        }
        assert!(json.contains("\"display_name\": \"デモ & \\\"Editeur\\\"\\nline\""));
        assert!(json.contains("\"stable_id\": \"id-1\""));
        assert!(json.contains("\"product_id\": \"id-demo\""));
        assert!(json.contains("\"account_scope\": \"CurrentUser\""));
        assert!(json.contains("\"kind\": \"Exe\""));
        assert!(json.contains("\"size_bytes\": 1024"));
        assert!(json.contains("\"hidden\": true"));
        let export = export_inventory_shareable_json_export(&entries);
        assert!(export.shareable());
        assert_eq!(export.schema_version, Some(1));
        assert_eq!(export.warning, SHAREABLE_INVENTORY_JSON_WARNING);
        assert!(export_inventory_shareable_json(&[]).contains("\"entries\": []"));
    }

    #[test]
    fn json_escaping_matches_rfc8259_controls_and_unicode() {
        let mut item = entry();
        item.display_name = "nul\u{0}\u{8}\u{c}\t\r\n\u{1f} ー / \\ \"".into();
        let machine = export_inventory_machine_json(&[item.clone()]);
        assert!(
            machine
                .contains("\"display_name\": \"nul\\u0000\\b\\f\\t\\r\\n\\u001f ー / \\\\ \\\"\"")
        );
        let shareable = export_inventory_shareable_json(&[item]);
        assert!(
            shareable
                .contains("\"display_name\": \"nul\\u0000\\b\\f\\t\\r\\n\\u001f ー / \\\\ \\\"\"")
        );
    }
}
