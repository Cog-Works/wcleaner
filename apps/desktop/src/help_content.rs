//! Contextual help content embedded into the desktop shell.
//!
//! The validated help index (`docs/help-topics.json`) and every referenced
//! Markdown guide are compiled into the binary: help must work fully offline
//! on a machine where only the installed executable is present, never from
//! repository-relative paths.

use zgx::compose::prelude::*;
use zgx::reactive::Signal;

const INDEX_JSON: &str = include_str!("../../../docs/help-topics.json");

fn document_text(path: &str) -> Option<&'static str> {
    // Every document referenced by the validated index. Index validation in
    // wcleaner-help rejects references outside docs/help/, so keying on the
    // repository-relative path is safe.
    Some(match path {
        "docs/help/backup-verification.md" => {
            include_str!("../../../docs/help/backup-verification.md")
        }
        "docs/help/browser-extension-review.md" => {
            include_str!("../../../docs/help/browser-extension-review.md")
        }
        "docs/help/browser-privacy-cleanup.md" => {
            include_str!("../../../docs/help/browser-privacy-cleanup.md")
        }
        "docs/help/command-line.md" => include_str!("../../../docs/help/command-line.md"),
        "docs/help/hunter-mode.md" => include_str!("../../../docs/help/hunter-mode.md"),
        "docs/help/irreversible-actions.md" => {
            include_str!("../../../docs/help/irreversible-actions.md")
        }
        "docs/help/junk-file-cleanup.md" => include_str!("../../../docs/help/junk-file-cleanup.md"),
        "docs/help/leftover-review.md" => include_str!("../../../docs/help/leftover-review.md"),
        "docs/help/licensing.md" => include_str!("../../../docs/help/licensing.md"),
        "docs/help/operation-recovery.md" => {
            include_str!("../../../docs/help/operation-recovery.md")
        }
        "docs/help/privacy-history-cleanup.md" => {
            include_str!("../../../docs/help/privacy-history-cleanup.md")
        }
        "docs/help/programs-inventory.md" => {
            include_str!("../../../docs/help/programs-inventory.md")
        }
        "docs/help/restore-points.md" => include_str!("../../../docs/help/restore-points.md"),
        "docs/help/selective-restore.md" => include_str!("../../../docs/help/selective-restore.md"),
        "docs/help/standard-uninstall.md" => {
            include_str!("../../../docs/help/standard-uninstall.md")
        }
        "docs/help/startup-management.md" => {
            include_str!("../../../docs/help/startup-management.md")
        }
        "docs/help/startup-recovery.md" => include_str!("../../../docs/help/startup-recovery.md"),
        "docs/help/support-diagnostics.md" => {
            include_str!("../../../docs/help/support-diagnostics.md")
        }
        "docs/help/traced-programs.md" => include_str!("../../../docs/help/traced-programs.md"),
        "docs/help/windows-apps.md" => include_str!("../../../docs/help/windows-apps.md"),
        "docs/help/windows-tools.md" => include_str!("../../../docs/help/windows-tools.md"),
        _ => return None,
    })
}

/// Render the contextual help panel for a module: every topic the validated
/// index associates with it, with full embedded guide text. Markdown is
/// presented as readable plain text — the guides are written to read cleanly
/// without rendering, and no network or repository path is ever consulted.
pub fn help_panel(
    module_ids: &[&str],
    close: Signal<bool>,
    scroll_offset: Signal<f32>,
    language: &str,
) -> View {
    use wcleaner_core::resources::tr;
    let index = wcleaner_help::HelpIndex::from_json(INDEX_JSON.as_bytes());
    let mut body = column().w_full().gap(10.);
    match index {
        Ok(index) => {
            let mut seen = std::collections::HashSet::new();
            let mut topics = Vec::new();
            for module_id in module_ids {
                for topic in index.for_module(module_id) {
                    if seen.insert(topic.topic_id.clone()) {
                        topics.push(topic);
                    }
                }
            }
            if topics.is_empty() {
                body = body.child(text(tr(language, "help.no-topics")).text_size(13.));
            }
            for topic in topics {
                body = body
                    .child(text(topic.title.clone()).text_size(18.))
                    .child(text(topic.summary.clone()).text_size(13.));
                if let Some(document) = document_text(&topic.document) {
                    body = body.child(text(document.to_string()).text_size(12.));
                }
            }
        }
        Err(_) => {
            body = body.child(text(tr(language, "help.no-topics")).text_size(13.));
        }
    }
    column()
        .w_full()
        .h_full()
        .p(16.)
        .gap(10.)
        .child(
            row().gap(8.).child(
                button()
                    .px(10.)
                    .py(6.)
                    .child(text(tr(language, "help.close")).text_size(13.))
                    .on_click(move || {
                        close.set(false);
                    }),
            ),
        )
        .child(
            scroll(scroll_offset)
                .w_full()
                .h_full()
                .scrollbar(true)
                .child(body),
        )
}
