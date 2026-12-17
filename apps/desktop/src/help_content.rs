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
    use super::{
        precision::{action, caption, colors, mono, phrase, space},
        scaled_font,
    };
    let c = colors();
    let t = |en: &'static str, de: &'static str| phrase(language, en, de);
    let mut shortcuts = column()
        .w_full()
        .gap(space::RELATED)
        .p(space::PANEL)
        .bg(rgb(c.surface))
        .rounded(12.)
        .border(1.)
        .border_color(rgb(c.border));
    for (keys, meaning) in [
        ("Ctrl+K", t("Filter this inventory", "Liste filtern")),
        (
            "F1 / F5",
            t(
                "Toggle help / refresh inventories",
                "Hilfe umschalten / Inventare aktualisieren",
            ),
        ),
        ("Ctrl+1…0", t("Switch modules", "Module wechseln")),
        (
            "Ctrl+R",
            t("Refresh inventories", "Inventare aktualisieren"),
        ),
        (
            "Alt+O / Alt+X",
            t("Settings / close app", "Einstellungen / App schließen"),
        ),
        (
            "Ctrl+Alt+T",
            t("Open Trace Logs", "Installationsprotokolle öffnen"),
        ),
        (
            "Ctrl+L",
            t(
                "Open monitored installation",
                "Überwachte Installation öffnen",
            ),
        ),
        (
            "Ctrl+U",
            t(
                "Arm the focused program's uninstall. Press again to confirm.",
                "Deinstallation des fokussierten Programms vormerken. Zum Bestätigen erneut drücken.",
            ),
        ),
        (
            "F2",
            t(
                "Review leftovers for the focused program",
                "Reste des fokussierten Programms prüfen",
            ),
        ),
        (
            "F3 / F4 / F6",
            t(
                "Switch tree / account scope / scan intensity",
                "Baum / Kontobereich / Suchstufe wechseln",
            ),
        ),
        (
            "F7 / F8 / F9",
            t(
                "Toggle item / select eligible items / clear",
                "Eintrag umschalten / mögliche auswählen / Auswahl aufheben",
            ),
        ),
        (
            "F10",
            t(
                "Review the selected changes",
                "Ausgewählte Änderungen prüfen",
            ),
        ),
        (
            "Ctrl+Enter",
            t(
                "Approve the reviewed selection. Applying it is a separate step.",
                "Geprüfte Auswahl genehmigen. Die Ausführung ist ein separater Schritt.",
            ),
        ),
        (
            "Esc",
            t("Back or cancel the review", "Zurück oder Prüfung abbrechen"),
        ),
    ] {
        shortcuts = shortcuts.child(
            row()
                .w_full()
                .gap(space::RELATED)
                .items_center()
                .flex_wrap()
                .child(
                    mono(keys, 11., c.primary)
                        .min_w(scaled_font(132.))
                        .bg(rgb(c.elevated))
                        .px(space::RELATED)
                        .py(space::TIGHT)
                        .rounded(4.),
                )
                .child(
                    text(meaning)
                        .grow()
                        .flex_basis(0.)
                        .min_w(scaled_font(120.))
                        .text_wrap(true)
                        .text_size(scaled_font(12.))
                        .text_color(rgb(c.secondary)),
                ),
        );
    }
    let mut body = column()
        .w_full()
        .p(space::SECTION)
        .gap(space::SECTION)
        .child(shortcuts);
    let missing = || {
        text(tr(language, "help.no-topics"))
            .text_size(scaled_font(13.))
            .text_color(rgb(c.secondary))
            .text_wrap(true)
    };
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
                body = body.child(missing());
            }
            for topic in topics {
                let mut card = column()
                    .w_full()
                    .p(space::PANEL)
                    .gap(space::GROUP)
                    .rounded(12.)
                    .bg(rgb(c.surface))
                    .border(1.)
                    .border_color(rgb(c.border))
                    .child(
                        text(topic.title.clone())
                            .text_size(scaled_font(16.))
                            .font_weight(600)
                            .text_color(rgb(c.primary))
                            .text_wrap(true),
                    )
                    .child(
                        text(topic.summary.clone())
                            .text_size(scaled_font(13.))
                            .text_color(rgb(c.secondary))
                            .text_wrap(true),
                    );
                if let Some(document) = wcleaner_help::document_text(&topic.document) {
                    card = card.child(
                        text(document.to_string())
                            .w_full()
                            .text_wrap(true)
                            .text_size(scaled_font(12.))
                            .line_height(scaled_font(18.))
                            .text_color(rgb(c.primary)),
                    );
                }
                body = body.child(card);
            }
        }
        Err(_) => body = body.child(missing()),
    }
    body = body.child(
        column()
            .w_full()
            .p(space::PANEL)
            .gap(space::RELATED)
            .child(caption("Lucide · ISC"))
            .child(
                text(include_str!("precision/LICENSE-lucide"))
                    .w_full()
                    .text_wrap(true)
                    .text_size(scaled_font(11.))
                    .text_color(rgb(c.secondary)),
            ),
    );
    column()
        .w_full()
        .h_full()
        .min_h(0.)
        .child(
            row()
                .w_full()
                .shrink_0()
                .items_center()
                .gap(space::GROUP)
                .px(space::SECTION)
                .py(space::PANEL)
                .bg(rgb(c.sidebar))
                .child(
                    caption(t("Help & shortcuts", "Hilfe & Tastenkürzel"))
                        .grow()
                        .flex_basis(0.)
                        .text_wrap(true),
                )
                .child(action(tr(language, "help.close")).on_click(move || {
                    close.set(false);
                })),
        )
        .child(
            scroll(scroll_offset)
                .w_full()
                .min_h(0.)
                .grow()
                .flex_basis(0.)
                .scrollbar(true)
                .child(body),
        )
}
