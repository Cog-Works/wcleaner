use wcleaner_core::{
    AccountScope, InstallEntry, InstallKind, RegistryView,
    inventory_view::{InventoryColumn, InventoryRow},
};
use wcleaner_exporters::{
    InventoryExportFormat as Format, export_inventory, export_inventory_details, export_table,
    export_trace_list, inventory_rows, list::Snapshot, wildcard_matches, write_new_report,
};
use wcleaner_trace_library::TraceLogSummary;
use wcleaner_tracing::TraceArchitecture;

fn installed() -> InstallEntry {
    InstallEntry {
        stable_id: "id-1".into(),
        display_name: "デモ & Éditeur".into(),
        version: Some("1.0".into()),
        publisher: Some("A < B".into()),
        install_location: Some(r"C:\演示".into()),
        uninstall_command: Some("remove --interactive".into()),
        quiet_uninstall_command: Some("silent-private".into()),
        registry_key: Some(r"HKCU\Demo".into()),
        product_id: Some("id-demo".into()),
        owner_sid: Some("S-1-private".into()),
        registry_view: Some(RegistryView::X86),
        account_scope: AccountScope::CurrentUser,
        kind: InstallKind::Exe,
        size_bytes: Some(1024),
        system_component: false,
        hidden: false,
    }
}

fn visible_program() -> InventoryRow {
    InventoryRow {
        entry: std::sync::Arc::new(installed()),
        comment: "my comment".into(),
        install_date: Some("2026-12-16".into()),
        website: Some("https://example.org".into()),
        update_link: None,
        help_link: None,
        display_icon: None,
        is_update: false,
        is_new: false,
        selected: false,
    }
}

fn trace() -> TraceLogSummary {
    TraceLogSummary {
        log_id: "id-2".into(),
        display_name: "A < B".into(),
        product_id: Some("id-demo".into()),
        version: Some("1.0".into()),
        created_epoch_seconds: 100,
        architecture: TraceArchitecture::Arm64,
        record_count: 6,
        automatic_records: 3,
        review_records: 2,
        blocked_records: 1,
        has_icon: true,
    }
}

fn cells(workbook: &str) -> Vec<Vec<String>> {
    const SS: &str = "urn:schemas-microsoft-com:office:spreadsheet";
    let doc = roxmltree::Document::parse(workbook).unwrap();
    assert!(doc.root_element().has_tag_name((SS, "Workbook")));
    assert!(
        doc.descendants()
            .all(|node| node.attribute((SS, "Formula")).is_none())
    );
    doc.descendants()
        .filter(|node| node.has_tag_name((SS, "Row")))
        .map(|row| {
            row.descendants()
                .filter(|node| node.has_tag_name((SS, "Data")))
                .map(|data| {
                    assert_eq!(data.attribute((SS, "Type")), Some("String"));
                    data.text().unwrap_or_default().to_owned()
                })
                .collect()
        })
        .collect()
}

#[test]
fn gui_list_snapshots_match_cli_bytes_and_respect_visible_columns() {
    let programs = Snapshot::Programs(vec![visible_program()], None);
    let traces = Snapshot::Traces(vec![trace()]);
    let visible = Snapshot::Programs(
        vec![visible_program()],
        Some(vec![
            InventoryColumn::Name,
            InventoryColumn::Comment,
            InventoryColumn::Size,
        ]),
    );
    for format in [Format::Txt, Format::Html, Format::Xls] {
        let standard = programs.render(format);
        assert_eq!(
            standard,
            export_inventory(&inventory_rows(&[installed()]), format)
        );
        assert_eq!(traces.render(format), export_trace_list(&[trace()], format));
        assert!(!standard.contains("my comment"));
        assert!(!standard.contains("silent-private"));
        assert!(!standard.contains("S-1-private"));
        let projected = visible.render(format);
        assert!(!projected.contains("remove --interactive"));
        assert!(projected.contains("my comment"));
        assert!(projected.contains("1 KB"));
    }
    let projected = cells(&visible.render(Format::Xls));
    assert_eq!(projected[0], ["Name", "Comment", "Size"]);
    assert_eq!(projected[1], ["デモ & Éditeur", "my comment", "1 KB"]);
}

#[test]
fn installed_details_are_opt_in_and_complete_without_excel() {
    let regular = cells(&export_inventory(
        &inventory_rows(&[installed()]),
        Format::Xls,
    ));
    let full = cells(&export_inventory_details(&[installed()], Format::Xls));
    assert_eq!(regular[0].len(), 13);
    assert_eq!(full[0].len(), 16);
    assert_eq!(full[0][..13], regular[0]);
    assert_eq!(
        full[1],
        [
            "id-1",
            "デモ & Éditeur",
            "1.0",
            "A < B",
            r"C:\演示",
            "remove --interactive",
            r"HKCU\Demo",
            "id-demo",
            "CurrentUser",
            "Exe",
            "1024",
            "false",
            "false",
            "X86",
            "silent-private",
            "S-1-private"
        ]
    );
}

#[test]
fn trace_list_does_not_truncate_at_gui_page_limit_or_need_excel() {
    let mut reports = vec![trace(); 201];
    reports[200].log_id = "last-id".into();
    let report = Snapshot::Traces(reports);
    assert_eq!(report.row_count(), 201);
    let workbook = cells(&report.render(Format::Xls));
    assert_eq!(workbook.len(), 202);
    assert_eq!(workbook[0].len(), 11);
    assert_eq!(
        workbook[201],
        [
            "last-id", "A < B", "id-demo", "1.0", "100", "6", "3", "2", "1", "Arm64", "true"
        ]
    );
    assert_eq!(cells(&export_trace_list(&[], Format::Xls)).len(), 1);
}

#[test]
fn formula_guards_preserve_literal_signs_unicode_and_leading_whitespace() {
    for literal in ["+1", "-2", "=3", "@a", "  +1", "\t=4", "\u{feff}@a", "＝5"] {
        let rows = [vec![literal.into()]];
        let xls = cells(&export_table(&["Name"], &rows, Format::Xls));
        assert_eq!(xls[1][0], format!("'{literal}"));
        assert_eq!(
            export_table(&["Name"], &rows, Format::Csv),
            format!("Name\n'{literal}\n")
        );
        assert!(export_table(&["Name"], &rows, Format::Html).contains(literal));
        assert_eq!(
            export_table(&["Name"], &rows, Format::Txt),
            format!("Name\n{}\n", literal.replace('\t', " "))
        );
    }
    let rows = [vec!["π\u{0}\u{fffe}\u{ffff}時".into()]];
    assert_eq!(
        cells(&export_table(&["Name"], &rows, Format::Xls))[1][0],
        "π���時"
    );
    let quoted = [vec!["=A(\"π\",1)".into()]];
    assert_eq!(
        export_table(&["Name"], &quoted, Format::Csv),
        "Name\n\"'=A(\"\"π\"\",1)\"\n"
    );
}

#[test]
fn repeated_save_does_not_replace_an_existing_destination() {
    let temp = tempfile::tempdir().unwrap();
    let file = temp.path().join("演示.xls");
    let original = export_trace_list(&[trace()], Format::Xls);
    write_new_report(&file, &original).unwrap();
    assert!(write_new_report(&file, "unexpected").is_err());
    assert_eq!(std::fs::read_to_string(file).unwrap(), original);
    assert_eq!(std::fs::read_dir(temp.path()).unwrap().count(), 1);
}

#[test]
fn wildcard_patterns_keep_backslashes_and_percent_literal_when_escaped() {
    assert!(wildcard_matches(r"c:\\演示\\**\?", r"C:\演示\tool?"));
    assert!(wildcard_matches("**?**", "π"));
    assert!(!wildcard_matches("**?**", ""));
    assert!(wildcard_matches("a%z", "A%Z"));
    assert!(!wildcard_matches("a%z", "AbcZ"));
}
