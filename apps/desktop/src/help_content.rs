//! Contextual help content embedded into the desktop shell.
//!
//! The validated help index (`docs/help-topics.json`) and every referenced
//! Markdown guide are compiled into the binary: help must work fully offline
//! on a machine where only the installed executable is present, never from
//! repository-relative paths.

use zgx::compose::prelude::*;
use zgx::reactive::Signal;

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
    let index = wcleaner_help::HelpIndex::embedded();
    let mut body = column().w_full().gap(10.);
    match index {
        Ok(index) => {
            let mut seen = std::collections::HashSet::new();
            let mut topics = Vec::new();
            for module_id in module_ids {
                for topic in index.for_module(module_id) {
                    if seen.insert(&topic.document) {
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
                if let Some(document) = wcleaner_help::document_text(&topic.document) {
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
