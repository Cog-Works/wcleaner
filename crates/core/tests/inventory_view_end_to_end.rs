use std::collections::BTreeMap;

use wcleaner_core::inventory_view::{
    InventoryColumn, InventoryEntryMetadata, InventoryGroupMode, InventoryListRow,
    InventoryProjection, InventorySortDirection, InventoryViewMode, InventoryViewState,
    InventoryVisualRow, inventory_empty_state_message, load_inventory_view_state_from,
    merge_inventory_entries, project_inventory, save_inventory_view_state_to,
    visual_inventory_rows,
};
use wcleaner_core::{AccountScope, InstallEntry, InstallKind, RegistryView};

fn entry(
    stable_id: &str,
    name: &str,
    publisher: &str,
    version: &str,
    size_bytes: u64,
) -> InstallEntry {
    InstallEntry {
        stable_id: stable_id.into(),
        display_name: name.into(),
        version: Some(version.into()),
        publisher: Some(publisher.into()),
        install_location: Some(format!(r"C:\Program Files\{name}")),
        uninstall_command: Some(format!(r"C:\Program Files\{name}\uninstall.exe")),
        quiet_uninstall_command: None,
        registry_key: Some(format!(
            r"HKLM\Software\Microsoft\Windows\CurrentVersion\Uninstall\{stable_id}"
        )),
        product_id: None,
        owner_sid: None,
        registry_view: Some(RegistryView::X64),
        account_scope: AccountScope::Machine,
        kind: InstallKind::Exe,
        size_bytes: Some(size_bytes),
        system_component: false,
        hidden: false,
    }
}

fn entry_metadata(install_date: &str) -> InventoryEntryMetadata {
    InventoryEntryMetadata {
        install_date: Some(install_date.into()),
        ..Default::default()
    }
}

fn visible_ids(projection: &InventoryProjection) -> Vec<String> {
    projection
        .rows
        .iter()
        .filter_map(|row| match row {
            InventoryListRow::Entry(row) => Some(row.entry.stable_id.clone()),
            InventoryListRow::GroupHeader { .. } => None,
        })
        .collect()
}

fn group_names(projection: &InventoryProjection) -> Vec<String> {
    projection
        .rows
        .iter()
        .filter_map(|row| match row {
            InventoryListRow::GroupHeader { name, .. } => Some(name.clone()),
            InventoryListRow::Entry(_) => None,
        })
        .collect()
}

fn visual_ids_and_selection(
    rows: &[InventoryVisualRow],
    projection: &wcleaner_core::inventory_view::InventoryProjection,
) -> Vec<(String, bool)> {
    let entry_row = |index: usize| match &projection.rows[index] {
        InventoryListRow::Entry(row) => Some((row.entry.stable_id.clone(), row.selected)),
        InventoryListRow::GroupHeader { .. } => None,
    };
    rows.iter()
        .flat_map(|row| match row {
            InventoryVisualRow::Entry(index) => entry_row(*index).into_iter().collect(),
            InventoryVisualRow::IconSet(indices) => indices
                .iter()
                .filter_map(|index| entry_row(*index))
                .collect(),
            InventoryVisualRow::GroupHeader { .. } => Vec::new(),
        })
        .collect()
}

#[test]
fn view_workflow_composes_filters_survives_refresh_and_restores_after_restart() {
    let temporary = tempfile::tempdir().unwrap();
    let state_path = temporary.path().join("inventory-view.json");
    let now = 1_767_830_400; // 2026-01-08T00:00:00Z

    let alpha = entry("alpha-stable", "Alpha Tool", "Contoso", "1.0", 100);
    let mut beta = entry(
        "beta-stable",
        "Security Update for Windows (KB500100)",
        "Microsoft",
        "1.0",
        200,
    );
    beta.system_component = true;
    beta.hidden = true;
    let gamma = entry("gamma-stable", "Gamma Suite", "Fabrikam", "2.0", 300);
    let baseline = vec![alpha.clone(), beta.clone(), gamma.clone()];
    let metadata = BTreeMap::from([
        ("alpha-stable".to_string(), entry_metadata("20240101")),
        ("beta-stable".to_string(), entry_metadata("20240102")),
        ("gamma-stable".to_string(), entry_metadata("20240103")),
    ]);

    let mut state = InventoryViewState::default();
    let first_observation = state.observe_inventory(&baseline, now);
    assert_eq!(first_observation.baseline_entries, 3);
    assert_eq!(first_observation.newly_seen, 0);
    assert_eq!(first_observation.deselected, 0);

    assert_eq!(state.view_mode, InventoryViewMode::Details);
    assert!(state.visible_columns.contains(&InventoryColumn::Name));
    assert!(
        !state
            .visible_columns
            .contains(&InventoryColumn::RegistryKey)
    );

    let initial = project_inventory(&state, &baseline, &metadata, "", now);
    assert_eq!(visible_ids(&initial), vec!["alpha-stable", "gamma-stable"]);
    assert_eq!(group_names(&initial), vec!["Other Programs"]);

    let mut recent_metadata = metadata.clone();
    recent_metadata.insert("alpha-stable".to_string(), entry_metadata("20260107"));
    let mut recent_state = InventoryViewState {
        new_only: true,
        ..Default::default()
    };
    recent_state.observe_inventory(&baseline, now);
    let recent = project_inventory(&state, &baseline, &recent_metadata, "", now);
    let alpha_row = recent
        .rows
        .iter()
        .filter_map(|row| match row {
            InventoryListRow::Entry(row) if row.entry.stable_id == "alpha-stable" => Some(row),
            _ => None,
        })
        .next()
        .unwrap();
    assert!(alpha_row.is_new);
    let recent = project_inventory(&recent_state, &baseline, &recent_metadata, "", now);
    assert_eq!(visible_ids(&recent), vec!["alpha-stable"]);

    state.toggle_selected("alpha-stable");
    state.toggle_selected("gamma-stable");
    for mode in [
        InventoryViewMode::Details,
        InventoryViewMode::List,
        InventoryViewMode::Icons,
    ] {
        state.view_mode = mode;
        let projection = project_inventory(&state, &baseline, &metadata, "", now);
        let visual = visual_inventory_rows(&projection, mode);
        assert_eq!(
            visual_ids_and_selection(&visual, &projection),
            vec![
                ("alpha-stable".to_string(), true),
                ("gamma-stable".to_string(), true)
            ],
            "mode {mode:?} must show the same rows and identity-based selection"
        );
    }
    state.view_mode = InventoryViewMode::Icons;

    state
        .assign_group(&["alpha-stable".to_string()], "Internet")
        .unwrap();
    state
        .set_comment("alpha-stable", "measurement tools")
        .unwrap();
    state.sort_column = InventoryColumn::Size;
    state.sort_direction = InventorySortDirection::Descending;
    state.group_mode = InventoryGroupMode::Custom;
    state.toggle_column(InventoryColumn::Website);
    state.include_hidden = true;
    state.include_system = true;
    state.updates_only = true;

    let composed = project_inventory(&state, &baseline, &metadata, "security", now);
    assert_eq!(visible_ids(&composed), vec!["beta-stable"]);
    assert_eq!(composed.visible_entries, 1);
    assert_eq!(composed.total_entries, 3);

    let wrong_search_field = project_inventory(&state, &baseline, &metadata, "measurement", now);
    assert!(
        wrong_search_field.rows.is_empty(),
        "the update filter must compose conjunctively with search"
    );
    state.updates_only = false;
    let comment_search = project_inventory(&state, &baseline, &metadata, "measurement", now);
    assert_eq!(visible_ids(&comment_search), vec!["alpha-stable"]);

    state.include_hidden = false;
    state.include_system = false;
    let hidden_by_flags = project_inventory(&state, &baseline, &metadata, "security", now);
    assert!(
        hidden_by_flags.rows.is_empty(),
        "hidden/system visibility filters must compose with search"
    );
    state.include_hidden = true;
    state.include_system = true;

    save_inventory_view_state_to(&state_path, &state).unwrap();
    let saved_document = std::fs::read_to_string(&state_path).unwrap();
    assert!(
        !saved_document.contains("\"selected_ids\""),
        "runtime row targeting state must not become persisted consent"
    );
    let restored = load_inventory_view_state_from(&state_path).unwrap();
    assert_eq!(restored.view_mode, InventoryViewMode::Icons);
    assert_eq!(restored.sort_column, InventoryColumn::Size);
    assert_eq!(restored.sort_direction, InventorySortDirection::Descending);
    assert_eq!(restored.group_mode, InventoryGroupMode::Custom);
    assert!(restored.visible_columns.contains(&InventoryColumn::Website));
    assert!(restored.include_hidden);
    assert!(restored.include_system);
    assert!(!restored.updates_only);
    assert_eq!(
        restored.custom_groups.get("alpha-stable"),
        Some(&"Internet".to_string())
    );
    assert_eq!(
        restored.comments.get("alpha-stable"),
        Some(&"measurement tools".to_string())
    );
    assert!(restored.present_ids.contains("alpha-stable"));
    assert!(restored.present_ids.contains("gamma-stable"));
    assert!(restored.selected_ids.is_empty());

    let mut changed_alpha = alpha.clone();
    changed_alpha.version = Some("1.1".into());
    let delta = entry("delta-stable", "Delta Newcomer", "Contoso", "1.0", 400);
    let refreshed = vec![changed_alpha.clone(), beta.clone(), delta.clone()];
    let merge = merge_inventory_entries(&baseline, refreshed);
    assert_eq!(merge.summary.added, 1);
    assert_eq!(merge.summary.removed, 1);
    assert_eq!(merge.summary.changed, 1);
    assert_eq!(merge.summary.unchanged, 1);

    let second_observation = state.observe_inventory(&merge.entries, now + 60);
    assert_eq!(second_observation.newly_seen, 1);
    assert_eq!(second_observation.missing, 1);
    assert_eq!(second_observation.deselected, 1);
    assert!(state.selected_ids.contains("alpha-stable"));
    assert!(!state.selected_ids.contains("gamma-stable"));

    state.new_only = true;
    state.include_hidden = false;
    state.include_system = false;
    state.group_mode = InventoryGroupMode::NewInstalls;
    let after_refresh = project_inventory(&state, &merge.entries, &metadata, "", now + 60);
    assert_eq!(visible_ids(&after_refresh), vec!["delta-stable"]);
    assert_eq!(group_names(&after_refresh), vec!["New Programs"]);

    state.new_only = false;
    state.include_hidden = true;
    state.include_system = true;
    state.group_mode = InventoryGroupMode::None;
    let sorted = project_inventory(&state, &merge.entries, &metadata, "", now + 60);
    assert_eq!(
        visible_ids(&sorted),
        vec!["delta-stable", "beta-stable", "alpha-stable"]
    );
    let alpha_row = sorted
        .rows
        .iter()
        .filter_map(|row| match row {
            InventoryListRow::Entry(row) if row.entry.stable_id == "alpha-stable" => Some(row),
            _ => None,
        })
        .next()
        .unwrap();
    assert!(alpha_row.selected);
    assert_eq!(alpha_row.entry.version.as_deref(), Some("1.1"));
    assert_eq!(alpha_row.comment, "measurement tools");

    let mut reappeared = merge.entries.clone();
    reappeared.push(gamma.clone());
    let third_observation = state.observe_inventory(&reappeared, now + 120);
    assert_eq!(third_observation.newly_seen, 1);
    assert_eq!(third_observation.deselected, 0);
    assert!(
        !state.selected_ids.contains("gamma-stable"),
        "a removed row must not resurrect stale targeting state when it reappears"
    );

    save_inventory_view_state_to(&state_path, &state).unwrap();
    let restarted = load_inventory_view_state_from(&state_path).unwrap();
    assert_eq!(restarted.view_mode, InventoryViewMode::Icons);
    assert_eq!(restarted.sort_column, InventoryColumn::Size);
    assert_eq!(restarted.group_mode, InventoryGroupMode::None);
    assert!(!restarted.new_only);
    assert!(restarted.present_ids.contains("delta-stable"));
    assert!(!restarted.present_ids.contains("missing-stable"));
    assert_eq!(
        restarted.first_seen_epoch.get("delta-stable"),
        Some(&(now + 60))
    );
    assert!(restarted.selected_ids.is_empty());
}

#[test]
fn hidden_and_system_filters_are_independent_and_compose_with_search() {
    let normal = entry("normal-stable", "Normal Tool", "Contoso", "1.0", 100);
    let mut hidden_only = entry("hidden-stable", "Hidden Tool", "Contoso", "1.0", 100);
    hidden_only.hidden = true;
    let mut system_only = entry("system-stable", "System Tool", "Contoso", "1.0", 100);
    system_only.system_component = true;
    let entries = vec![normal, hidden_only, system_only];
    let metadata = BTreeMap::<String, InventoryEntryMetadata>::new();
    let mut state = InventoryViewState {
        group_mode: InventoryGroupMode::None,
        ..Default::default()
    };

    let projection = project_inventory(&state, &entries, &metadata, "tool", 0);
    assert_eq!(visible_ids(&projection), vec!["normal-stable"]);
    assert_eq!(projection.hidden_excluded, 1);
    assert_eq!(projection.system_excluded, 1);

    state.include_hidden = true;
    let projection = project_inventory(&state, &entries, &metadata, "tool", 0);
    assert_eq!(
        visible_ids(&projection),
        vec!["hidden-stable", "normal-stable"]
    );

    state.include_system = true;
    let projection = project_inventory(&state, &entries, &metadata, "tool", 0);
    assert_eq!(
        visible_ids(&projection),
        vec!["hidden-stable", "normal-stable", "system-stable"]
    );

    let projection = project_inventory(&state, &entries, &metadata, "system", 0);
    assert_eq!(visible_ids(&projection), vec!["system-stable"]);
}

#[test]
fn empty_and_error_states_are_explicit_and_nondestructive() {
    let state = InventoryViewState::default();
    let metadata = BTreeMap::<String, InventoryEntryMetadata>::new();

    let error =
        inventory_empty_state_message(Some("registry view unavailable"), 0, 0, "", &state).unwrap();
    assert!(error.contains("Inventory unavailable"));
    assert!(error.contains("registry view unavailable"));

    let empty = inventory_empty_state_message(None, 0, 0, "", &state).unwrap();
    assert!(empty.contains("No installed programs"));

    let alpha = entry("alpha-stable", "Alpha Tool", "Contoso", "1.0", 100);
    let projection = project_inventory(&state, &[alpha], &metadata, "no-such-program", 0);
    assert!(projection.rows.is_empty());
    let no_match = inventory_empty_state_message(None, 1, 0, "no-such-program", &state).unwrap();
    assert!(no_match.contains("No programs match \u{201c}no-such-program\u{201d}."));
    assert_eq!(
        no_match.contains("left out"),
        !state.include_hidden || !state.include_system
    );
    let mut narrowed = state.clone();
    narrowed.new_only = true;
    let filtered = inventory_empty_state_message(None, 1, 0, "", &narrowed).unwrap();
    assert!(filtered.contains("Only New is shown."));

    assert!(inventory_empty_state_message(None, 1, 1, "", &state).is_none());
}

#[test]
fn corrupt_saved_views_fail_closed_to_defaults_instead_of_guessing() {
    let temporary = tempfile::tempdir().unwrap();
    let state_path = temporary.path().join("inventory-view.json");
    std::fs::write(
        &state_path,
        br#"{"schema_version":999,"view_mode":"icons"}"#,
    )
    .unwrap();
    assert!(load_inventory_view_state_from(&state_path).is_err());

    std::fs::write(&state_path, b"not json").unwrap();
    assert!(load_inventory_view_state_from(&state_path).is_err());
}
