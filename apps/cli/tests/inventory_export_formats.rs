#![cfg(windows)]

use std::path::{Path, PathBuf};
use std::process::Output;

use wcleaner_core::RegistryView;
use wcleaner_windows::{DesktopInstallDiscoveryFixture, DesktopInstallSourceRecord};

fn path_arg(path: &Path) -> String {
    path.display().to_string()
}

fn uninstall_key(child: &str) -> String {
    format!(r"HKLM\Software\Microsoft\Windows\CurrentVersion\Uninstall\{child}")
}

fn visible_inventory_record(
    child: &str,
    display_name: &str,
    publisher: &str,
    install_location: &str,
) -> DesktopInstallSourceRecord {
    inventory_record(child, display_name, publisher, install_location, false)
}

fn inventory_record(
    child: &str,
    display_name: &str,
    publisher: &str,
    install_location: &str,
    system_component: bool,
) -> DesktopInstallSourceRecord {
    DesktopInstallSourceRecord::UninstallRegistry {
        registry_key: uninstall_key(child),
        registry_view: RegistryView::X64,
        display_name: display_name.into(),
        version: Some("1.0.0".into()),
        publisher: Some(publisher.into()),
        install_location: Some(install_location.into()),
        uninstall_command: Some(format!("{install_location}\\uninstall.exe")),
        quiet_uninstall_command: None,
        product_id: None,
        owner_sid: None,
        size_bytes: Some(1024),
        system_component,
    }
}

fn write_inventory_fixture(
    temp: &tempfile::TempDir,
    records: Vec<DesktopInstallSourceRecord>,
) -> PathBuf {
    let path = temp.path().join("inventory-fixture.json");
    let document = DesktopInstallDiscoveryFixture::new(records);
    std::fs::write(&path, serde_json::to_vec_pretty(&document).unwrap()).unwrap();
    path
}

fn cli_output(args: &[String], envs: &[(&str, String)]) -> Output {
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_wcleaner-cli"));
    command.env_remove(wcleaner_windows::TEST_DESKTOP_INSTALL_FIXTURE_ENV);
    command.args(args);
    for (name, value) in envs {
        command.env(name, value);
    }
    command.output().unwrap()
}

fn cli_success(args: &[String], envs: &[(&str, String)]) -> Output {
    let output = cli_output(args, envs);
    assert!(
        output.status.success(),
        "CLI failed: status={:?}\nstdout={}\nstderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn isolated_env(local_app_data: &Path, inventory_fixture: &Path) -> Vec<(&'static str, String)> {
    vec![
        (
            wcleaner_windows::TEST_DESKTOP_INSTALL_FIXTURE_ENV,
            path_arg(inventory_fixture),
        ),
        ("LOCALAPPDATA", path_arg(local_app_data)),
    ]
}

fn spreadsheet_rows(workbook: &str) -> Vec<Vec<String>> {
    const SS: &str = "urn:schemas-microsoft-com:office:spreadsheet";
    let document = roxmltree::Document::parse(workbook).unwrap();
    assert!(document.root_element().has_tag_name((SS, "Workbook")));
    assert!(
        document
            .descendants()
            .all(|node| node.attribute((SS, "Formula")).is_none())
    );
    document
        .descendants()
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

fn names_matching(pattern: &str, fixture: &Path, envs: &[(&str, String)]) -> Vec<String> {
    let args = vec![
        "inventory".into(),
        "list".into(),
        "/m".into(),
        pattern.into(),
        "--inventory-fixture".into(),
        path_arg(fixture),
    ];
    let output = cli_success(&args, envs);
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| line.split('\t').nth(1).unwrap().to_owned())
        .collect()
}

fn trace_file_record(
    sequence: u64,
    relative_path: &str,
) -> wcleaner_tracing::NormalizedTraceRecord {
    wcleaner_tracing::NormalizedTraceRecord {
        sequence,
        operation: wcleaner_tracing::NormalizedOperation::Create,
        target: wcleaner_tracing::NormalizedTarget::File {
            path: wcleaner_tracing::ScopedPath {
                scope: wcleaner_tracing::TracePathScope::UserLocalAppData,
                placeholder: "<LOCALAPPDATA>".into(),
                relative_path: relative_path.into(),
            },
            is_dir: false,
        },
        before_state: Some(wcleaner_tracing::TraceBeforeState::Absent),
        ownership_confidence: wcleaner_core::Confidence::High,
        shared_resource: false,
        metadata: std::collections::BTreeMap::from([(
            "post_capture_file_sha256".to_string(),
            "0".repeat(64),
        )]),
        disposition: wcleaner_tracing::ReplayDisposition::Automatic,
        review_reasons: Vec::new(),
    }
}

fn synthetic_trace_log(log_id: &str, display_name: &str) -> wcleaner_trace_library::TraceLog {
    wcleaner_trace_library::TraceLog {
        schema_version: wcleaner_trace_library::TRACE_LOG_SCHEMA_VERSION,
        log_id: log_id.into(),
        display_name: display_name.into(),
        product_id: Some(format!("{log_id}-product")),
        version: Some("1.0.0".into()),
        created_epoch_seconds: 100,
        icon: None,
        normalized_trace: wcleaner_tracing::NormalizedTrace {
            schema_version: wcleaner_tracing::TRACE_SCHEMA_VERSION,
            trace_id: format!("trace-{log_id}"),
            architecture: wcleaner_tracing::TraceArchitecture::X64,
            os: wcleaner_tracing::TraceOs {
                product: "Windows".into(),
                version: "10.0".into(),
                build: 20348,
            },
            records: vec![trace_file_record(1, "WidgetCorp/Widget/settings.ini")],
            replay: wcleaner_tracing::ReplaySummary {
                automatic: 1,
                requires_review: 0,
                blocked: 0,
                can_auto_apply: true,
            },
        },
    }
}

fn install_trace_logs(local_app_data: &Path, logs: &[wcleaner_trace_library::TraceLog]) {
    let library = wcleaner_trace_library::TraceLibrary::new(
        local_app_data.join("WCleaner").join("TraceLibrary"),
    );
    for log in logs {
        library.install_log(log).unwrap();
    }
}

#[test]
fn cli_name_wildcards_support_unicode_and_escaped_literals_end_to_end() {
    let temp = tempfile::tempdir().unwrap();
    let literal_backslash = format!("literal{}", '\\');
    let records = vec![
        visible_inventory_record(
            "UnicodeWildcard",
            "éåøü",
            "WCleaner Fixture Publisher",
            r"C:\Program Files\UnicodeWildcard",
        ),
        visible_inventory_record(
            "LiteralStar",
            "literal*",
            "WCleaner Fixture Publisher",
            r"C:\Program Files\LiteralStar",
        ),
        visible_inventory_record(
            "LiteralQuestion",
            "literal?",
            "WCleaner Fixture Publisher",
            r"C:\Program Files\LiteralQuestion",
        ),
        visible_inventory_record(
            "LiteralBackslash",
            &literal_backslash,
            "WCleaner Fixture Publisher",
            r"C:\Program Files\LiteralBackslash",
        ),
        visible_inventory_record(
            "LiteralX",
            "literalx",
            "WCleaner Fixture Publisher",
            r"C:\Program Files\LiteralX",
        ),
        visible_inventory_record(
            "LiteralPercent",
            "100% exact",
            "WCleaner Fixture Publisher",
            r"C:\Program Files\LiteralPercent",
        ),
        visible_inventory_record(
            "PercentDecoy",
            "100x exact",
            "WCleaner Fixture Publisher",
            r"C:\Program Files\PercentDecoy",
        ),
    ];
    let fixture = write_inventory_fixture(&temp, records);
    let local_app_data = temp.path().join("local-app-data");
    let envs = isolated_env(&local_app_data, &fixture);

    assert_eq!(names_matching("????", &fixture, &envs), ["éåøü"]);
    assert_eq!(names_matching("literal\\*", &fixture, &envs), ["literal*"]);
    assert_eq!(names_matching("literal\\?", &fixture, &envs), ["literal?"]);
    let escaped_trailing_backslash = format!("literal{}{}", '\\', '\\');
    assert_eq!(
        names_matching(&escaped_trailing_backslash, &fixture, &envs),
        [literal_backslash]
    );
    assert_eq!(
        names_matching("100% exact", &fixture, &envs),
        ["100% exact"]
    );

    let unescaped = names_matching("literal*", &fixture, &envs);
    assert_eq!(
        unescaped.len(),
        4,
        "unexpected wildcard rows: {unescaped:?}"
    );
    for expected in ["literal*", "literal?", "literalx"] {
        assert!(unescaped.iter().any(|name| name == expected));
    }
    assert!(
        unescaped
            .iter()
            .any(|name| name == &format!("literal{}", '\\'))
    );
}

#[test]
fn cli_inventory_exports_preserve_unicode_and_guard_spreadsheet_formulas_end_to_end() {
    let temp = tempfile::tempdir().unwrap();
    let unicode_location = r"C:\Program Files\π演示";
    let records = vec![
        visible_inventory_record(
            "UnicodeFormula",
            "=cmd() π演示",
            "A&B <Éditeur>",
            unicode_location,
        ),
        visible_inventory_record(
            "PlainUnicode",
            "Plain Unicode 演示",
            "WCleaner Fixture Publisher",
            r"C:\Program Files\PlainUnicode",
        ),
        inventory_record(
            "HiddenUnicode",
            "hidden π export",
            "WCleaner Fixture Publisher",
            r"C:\Program Files\HiddenUnicode",
            true,
        ),
    ];
    let fixture = write_inventory_fixture(&temp, records);
    let local_app_data = temp.path().join("local-app-data");
    let envs = isolated_env(&local_app_data, &fixture);

    for format in ["txt", "html", "xls"] {
        let output_path = temp.path().join(format!("inventory.{format}"));
        let args = vec![
            "inventory".into(),
            "export".into(),
            "--inventory-fixture".into(),
            path_arg(&fixture),
            "--format".into(),
            format.into(),
            "--output".into(),
            path_arg(&output_path),
        ];
        let output = cli_success(&args, &envs);
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["entries"].as_u64(), Some(2));
        let exported = std::fs::read_to_string(&output_path).unwrap();
        assert!(!exported.contains("hidden π export"));

        match format {
            "txt" => {
                let lines = exported.lines().collect::<Vec<_>>();
                assert_eq!(lines.len(), 3);
                assert_eq!(lines[0].split('\t').count(), 13);
                assert!(exported.contains("=cmd() π演示"));
                assert!(exported.contains(unicode_location));
                assert!(exported.contains(&format!("{unicode_location}\\uninstall.exe")));
            }
            "html" => {
                assert_eq!(exported.matches("<tr>").count(), 3);
                assert!(exported.contains("=cmd() π演示"));
                assert!(exported.contains("A&amp;B &lt;Éditeur&gt;"));
                assert!(!exported.contains("A&B <Éditeur>"));
                assert!(exported.contains(unicode_location));
                assert!(exported.contains(&format!("{unicode_location}\\uninstall.exe")));
            }
            _ => {
                let rows = spreadsheet_rows(&exported);
                assert_eq!(rows.len(), 3);
                assert!(rows.iter().all(|row| row.len() == 13));
                let formula_row = rows
                    .iter()
                    .skip(1)
                    .find(|row| row[1].contains("π演示"))
                    .expect("formula row missing");
                assert_eq!(formula_row[1], "'=cmd() π演示");
                assert_eq!(formula_row[3], "A&B <Éditeur>");
                assert_eq!(formula_row[4], unicode_location);
                assert_eq!(formula_row[5], format!("{unicode_location}\\uninstall.exe"));
                assert!(
                    rows.iter()
                        .skip(1)
                        .any(|row| row[1] == "Plain Unicode 演示")
                );
            }
        }
    }
}

#[test]
fn cli_manual_export_alias_writes_full_installed_and_traced_lists_without_host_state() {
    let temp = tempfile::tempdir().unwrap();
    let records = vec![
        visible_inventory_record(
            "MatrixAlpha",
            "Inventory α unique",
            "WCleaner Fixture Publisher",
            r"C:\Program Files\MatrixAlpha",
        ),
        visible_inventory_record(
            "MatrixBeta",
            "Inventory β unique",
            "WCleaner Fixture Publisher",
            r"C:\Program Files\MatrixBeta",
        ),
    ];
    let fixture = write_inventory_fixture(&temp, records);
    let local_app_data = temp.path().join("local-app-data");
    install_trace_logs(
        &local_app_data,
        &[
            synthetic_trace_log("trace-alpha-1", "Traced α unique"),
            synthetic_trace_log("trace-formula-1", "=Traced π formula"),
        ],
    );
    let envs = isolated_env(&local_app_data, &fixture);

    for list_flag in ["/all", "/traced"] {
        let installed = list_flag == "/all";
        let expected_columns = if installed { 13 } else { 11 };
        for format_flag in ["/txt", "/html", "/xls"] {
            let extension = format_flag.trim_start_matches('/');
            let output_path = temp.path().join(format!(
                "manual-{}.{extension}",
                list_flag.trim_start_matches('/')
            ));
            let args = vec![
                "/export".into(),
                path_arg(&output_path),
                list_flag.into(),
                format_flag.into(),
            ];
            let output = cli_success(&args, &envs);
            let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            if installed {
                assert_eq!(report["entries"].as_u64(), Some(2));
            } else {
                assert_eq!(report["row_count"].as_u64(), Some(2));
            }

            let exported = std::fs::read_to_string(&output_path).unwrap();
            if installed {
                assert!(exported.contains("Inventory α unique"));
                assert!(exported.contains("Inventory β unique"));
                assert!(!exported.contains("Traced α unique"));
                assert!(exported.contains("Install Location"));
                assert!(exported.contains("Uninstall Command"));
            } else {
                assert!(exported.contains("Traced α unique"));
                assert!(exported.contains("=Traced π formula"));
                assert!(!exported.contains("Inventory α unique"));
                assert!(exported.contains("Architecture"));
            }

            match format_flag {
                "/txt" => {
                    let lines = exported.lines().collect::<Vec<_>>();
                    assert_eq!(lines.len(), 3);
                    assert_eq!(lines[0].split('\t').count(), expected_columns);
                }
                "/html" => {
                    assert_eq!(exported.matches("<tr>").count(), 3);
                    assert_eq!(exported.matches("<th>").count(), expected_columns);
                }
                _ => {
                    let rows = spreadsheet_rows(&exported);
                    assert_eq!(rows.len(), 3);
                    assert!(rows.iter().all(|row| row.len() == expected_columns));
                    if !installed {
                        assert!(
                            rows.iter()
                                .skip(1)
                                .any(|row| row[1] == "'=Traced π formula")
                        );
                    }
                }
            }
        }
    }
}
