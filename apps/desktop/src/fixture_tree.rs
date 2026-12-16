//! Checked-tree keyboard fixture: proves zgx tree keyboard semantics
//! (active-descendant navigation, open/close, Home/End, typeahead) and
//! checkbox keyboard semantics (Space toggle, checked state exposure) with
//! OS-level key input. `--fixture-tree` renders this instead of the shell.
//! State snapshots stream to a jsonl file so an external harness can drive
//! real keystrokes and verify every transition a screen reader would announce.

use super::precision::space;
use std::time::Duration;

use zgx::compose::prelude::*;
use zgx_components::{TreeChildren, TreeItem, tree};

fn fixture_children(parent: Option<&str>) -> TreeChildren {
    TreeChildren::Ready(match parent {
        None => vec![
            TreeItem::parent("system-tools", "System Tools"),
            TreeItem::parent("user-apps", "User Applications"),
            TreeItem::parent("drivers", "Drivers"),
            TreeItem::leaf("orphans", "Orphaned Entries"),
        ],
        Some("system-tools") => (0..40)
            .map(|i| TreeItem::leaf(format!("tool-{i}"), format!("System Tool {i:02}")))
            .collect(),
        Some("user-apps") => (0..40)
            .map(|i| {
                if i % 5 == 0 {
                    TreeItem::parent(format!("app-group-{i}"), format!("App Group {i:02}"))
                } else {
                    TreeItem::leaf(format!("app-{i}"), format!("User App {i:02}"))
                }
            })
            .collect(),
        Some("drivers") => (0..15)
            .map(|i| TreeItem::leaf(format!("driver-{i}"), format!("Driver {i:02}")))
            .collect(),
        Some(id) if id.starts_with("app-group-") => (0..8)
            .map(|i| TreeItem::leaf(format!("{id}-child-{i}"), format!("{id} child {i}")))
            .collect(),
        Some(_) => Vec::new(),
    })
}

pub fn fixture_tree_component() -> View {
    component(fixture_tree_view)
}

fn fixture_tree_view(cx: &mut zgx::compose::Context) -> View {
    let runtime = cx.runtime();
    let open = runtime.signal(Vec::<String>::new());
    let selected = runtime.signal(None::<String>);
    let checked_tools = runtime.signal(false);
    let checked_apps = runtime.signal(false);
    let checked_drivers = runtime.signal(false);

    // State capture: stream what a screen reader perceives — the active
    // descendant (selected), open items, and checkbox states — so the
    // harness can correlate each OS-level keystroke with its transition.
    {
        let (selected, open, checked_tools, checked_apps, checked_drivers) = (
            selected.clone(),
            open.clone(),
            checked_tools.clone(),
            checked_apps.clone(),
            checked_drivers.clone(),
        );
        cx.tasks().spawn(async move {
            let path = std::env::temp_dir().join("wcleaner-tree-state.jsonl");
            let mut sequence = 0u64;
            loop {
                let line = serde_json::json!({
                    "seq": sequence,
                    "selected": selected.with_untracked(Clone::clone),
                    "open": open.with_untracked(Clone::clone),
                    "checked": {
                        "system-tools": checked_tools.with_untracked(|v| *v),
                        "user-apps": checked_apps.with_untracked(|v| *v),
                        "drivers": checked_drivers.with_untracked(|v| *v),
                    },
                });
                if let Ok(mut existing) = std::fs::read_to_string(&path)
                    .or_else(|_| Ok::<String, std::io::Error>(String::new()))
                {
                    existing.push_str(&line.to_string());
                    existing.push('\n');
                    let _ = std::fs::write(&path, existing);
                }
                sequence += 1;
                zgx::timer::sleep(Duration::from_millis(200)).await;
            }
        });
    }

    let tree_view = tree("Fixture programs", fixture_children, open, selected, |_| {});

    column()
        .gap(space::GROUP)
        .p(space::PANEL)
        .child(text("Checked-tree keyboard fixture").text_size(18.))
        .child(
            row()
                .gap(space::PANEL)
                .child(
                    column()
                        .w(420.)
                        .h(420.)
                        .child(
                            text("Tree: arrows move, right/left open-close, Home/End jump")
                                .text_size(11.),
                        )
                        .child(tree_view),
                )
                .child(
                    column()
                        .gap(space::RELATED)
                        .child(text("Batch selection (Space toggles when focused)").text_size(11.))
                        .child(checkbox("System Tools batch", checked_tools))
                        .child(checkbox("User Applications batch", checked_apps))
                        .child(checkbox("Drivers batch", checked_drivers)),
                ),
        )
}
