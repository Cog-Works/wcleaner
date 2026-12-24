//! Searchable, fully offline contextual help. The short answers sit above
//! the complete guides from the validated embedded documentation index.
//! Searching or expanding a topic never rebuilds the search editor.
use crate::{
    DesktopModule,
    precision::{active_label, caption, colors, heading, icon, phrase, rule, space},
    scaled_font,
};
use wcleaner_core::resources::tr;
use zgx::{
    compose::{ModalPlacement, PlacementEdge, prelude::*, switch_keeping_focus},
    input::{EventPhase, InputEvent, Key},
    reactive::Signal,
    scene::Insets,
};

/// Keep the steps honest when the prototype shows simulated removal,
/// ownership or backup validation that the live session cannot promise.
fn steps(module: &DesktopModule, lang: &str) -> [&'static str; 4] {
    let t = |en: &'static str, de: &'static str| phrase(lang, en, de);
    match module {
        DesktopModule::Home => [
            t("How do I start?", "Wie fange ich an?"),
            t(
                "Type to find a tool, an installed program or a junk file.",
                "Tippe, um ein Werkzeug, ein Programm oder eine Junk-Datei zu finden.",
            ),
            t(
                "Use the arrow keys to choose, then press Enter to open.",
                "Wähle mit den Pfeiltasten und öffne mit der Eingabetaste.",
            ),
            t(
                "Opening a result never changes anything on this PC.",
                "Das Öffnen eines Treffers ändert nichts an diesem PC.",
            ),
        ],
        DesktopModule::JunkFiles => [
            t(
                "How do I clean temporary files?",
                "Wie bereinige ich temporäre Dateien?",
            ),
            t(
                "Select a file or its colored sector to include it in the cleanup. The center shows the selected size.",
                "Wähle eine Datei oder ihren farbigen Sektor. In der Mitte steht die Größe der Auswahl.",
            ),
            t(
                "Choose Review cleanup, check the file paths and approve the list. Approving deletes nothing.",
                "Öffne die Vorschau, prüfe die Pfade und gib die Liste frei. Die Freigabe löscht nichts.",
            ),
            t(
                "Choose Delete to remove the files for good. They have no backup and can't be restored.",
                "Mit Löschen entfernst du die Dateien endgültig. Es gibt keine Sicherung und keine Wiederherstellung.",
            ),
        ],
        DesktopModule::Programs => [
            t(
                "How do I uninstall programs?",
                "Wie deinstalliere ich Programme?",
            ),
            t(
                "Tick one or more programs, check the list and approve it. They are uninstalled one at a time.",
                "Hake Programme an, prüfe die Liste und gib sie frei. Sie werden nacheinander deinstalliert.",
            ),
            t(
                "Press F2 to review leftovers and F3 to switch between registry keys and files.",
                "F2 öffnet die Rückstände. F3 wechselt zwischen Registrierung und Dateien.",
            ),
            t(
                "Select only owned items. Changing the scan scope clears your selection.",
                "Wähle nur eindeutig zugeordnete Einträge. Bei einem neuen Suchbereich wird die Auswahl gelöscht.",
            ),
        ],
        DesktopModule::Hunter => [
            t(
                "How do I identify a window?",
                "Wie identifiziere ich ein Fenster?",
            ),
            t(
                "Choose a detected window in the list.",
                "Wähle ein erkanntes Fenster in der Liste.",
            ),
            t(
                "Check the executable and process ID in the target.",
                "Prüfe die Programmdatei und Prozess-ID des Ziels.",
            ),
            t(
                "Verify the matched program before inspecting its leftovers.",
                "Prüfe das zugehörige Programm, bevor du seine Rückstände untersuchst.",
            ),
        ],
        DesktopModule::WindowsApps => [
            t(
                "What is a provisioned app?",
                "Was ist eine bereitgestellte App?",
            ),
            t(
                "Check the scope of each Windows package.",
                "Prüfe den Bereich jedes Windows-Pakets.",
            ),
            t(
                "User packages belong to the active account.",
                "Benutzerpakete gehören zum aktiven Konto.",
            ),
            t(
                "Provisioned packages are also included when Windows creates a new account.",
                "Bereitgestellte Pakete sind auch in neuen Windows-Konten enthalten.",
            ),
        ],
        DesktopModule::BrowserCleaner => [
            t(
                "How do I clear a browser cache?",
                "Wie leere ich einen Browser-Cache?",
            ),
            t(
                "Choose the specific browser profile and type of data to clear.",
                "Wähle das Browserprofil und den zu löschenden Datentyp.",
            ),
            t(
                "Check offline storage separately. Clearing it may remove saved website data.",
                "Prüfe den Offlinespeicher separat. Dabei können Websitedaten verloren gehen.",
            ),
            t(
                "Close the selected browser and review the cleanup before confirming.",
                "Schließe den Browser und prüfe die Bereinigung, bevor du bestätigst.",
            ),
        ],
        DesktopModule::BrowserExtensions => [
            t(
                "What permissions should I check?",
                "Welche Berechtigungen sollte ich prüfen?",
            ),
            t(
                "Filter extensions by browser and verify the profile.",
                "Filtere nach Browser und prüfe das Profil.",
            ),
            t(
                "Look for extensions with access to all URLs or native messaging.",
                "Achte auf Zugriff auf alle URLs oder auf Native Messaging.",
            ),
            t(
                "Check the publisher before allowing access.",
                "Prüfe den Herausgeber, bevor du den Zugriff zulässt.",
            ),
        ],
        DesktopModule::Autoruns => [
            t(
                "How do I change startup behavior?",
                "Wie ändere ich den Autostart?",
            ),
            t(
                "Choose Startup, Services or Tasks.",
                "Wähle Autostart, Dienste oder Aufgaben.",
            ),
            t(
                "Check the publisher and executable path.",
                "Prüfe Herausgeber und Programmpfad.",
            ),
            t(
                "Disable an eligible startup entry to stop it launching at sign-in without uninstalling it.",
                "Deaktiviere einen geeigneten Eintrag, um den Start bei der Anmeldung ohne Deinstallation zu verhindern.",
            ),
        ],
        DesktopModule::Tools => [
            t(
                "Which tools require approval?",
                "Welche Tools benötigen eine Bestätigung?",
            ),
            t(
                "Check the executable and access level before launch.",
                "Prüfe vor dem Start den Programmpfad und die Berechtigungsstufe.",
            ),
            t(
                "Standard tools use your current Windows permissions.",
                "Standardtools verwenden deine aktuellen Windows-Berechtigungen.",
            ),
            t(
                "Check the Windows administrator prompt before approving an elevated tool.",
                "Prüfe die Windows-Abfrage, bevor du ein Tool mit erhöhten Rechten startest.",
            ),
        ],
        DesktopModule::TraceLogs => [
            t(
                "What does a trace record?",
                "Was zeichnet ein Protokoll auf?",
            ),
            t(
                "Locate the installation by name and date.",
                "Suche die Installation nach Name und Datum.",
            ),
            t(
                "Compare changed files and registry keys.",
                "Vergleiche geänderte Dateien und Registrierungsschlüssel.",
            ),
            t(
                "Treat the captured paths as evidence, not commands to run.",
                "Die aufgezeichneten Pfade sind Hinweise, keine Befehle.",
            ),
        ],
        DesktopModule::Backups => [
            t(
                "How do I restore a backup?",
                "Wie stelle ich eine Sicherung wieder her?",
            ),
            t(
                "Match the recovery point to the program and date.",
                "Vergleiche den Wiederherstellungspunkt mit Programm und Datum.",
            ),
            t(
                "Only verified backups can be restored. Review the selected items first.",
                "Nur geprüfte Sicherungen können wiederhergestellt werden. Prüfe zuerst die Auswahl.",
            ),
            t(
                "Recovering files does not reverse a vendor uninstall.",
                "Die Wiederherstellung von Dateien macht eine Deinstallation nicht rückgängig.",
            ),
        ],
        DesktopModule::OperationHistory => [
            t(
                "How do I verify an operation?",
                "Wie überprüfe ich einen Vorgang?",
            ),
            t(
                "Find the event by its date and time.",
                "Suche das Ereignis nach Datum und Uhrzeit.",
            ),
            t(
                "Check the recorded result, including any skipped items or errors.",
                "Prüfe das Ergebnis auf übersprungene Einträge oder Fehler.",
            ),
            t(
                "Launched means a process started, not that its operation succeeded.",
                "Gestartet heißt nur, dass der Prozess lief, nicht, dass er erfolgreich war.",
            ),
        ],
        DesktopModule::Settings => [
            t(
                "How do I reduce animation?",
                "Wie reduziere ich Animationen?",
            ),
            t(
                "Turn on Reduce motion in Settings.",
                "Aktiviere „Bewegung reduzieren“ in den Einstellungen.",
            ),
            t(
                "Page transitions and disk sweeps will stop.",
                "Seitenwechsel und Sektorbewegungen werden nicht mehr animiert.",
            ),
            t(
                "WCleaner also respects the system motion preference.",
                "WCleaner berücksichtigt auch die Bewegungseinstellung des Systems.",
            ),
        ],
    }
}

fn shortcuts(lang: &str) -> [(&'static str, &'static str); 16] {
    let t = |en: &'static str, de: &'static str| phrase(lang, en, de);
    [
        ("Ctrl+F", t("Search this page", "Diese Seite durchsuchen")),
        (
            "Ctrl+K",
            t(
                "Open the actions for this page",
                "Aktionen dieser Seite öffnen",
            ),
        ),
        ("F5", t("Refresh this view", "Ansicht aktualisieren")),
        ("F1", t("Open or close Help", "Hilfe öffnen oder schließen")),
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
                "Review the uninstall of the ticked programs. Nothing starts yet.",
                "Deinstallation der angehakten Programme prüfen. Es startet noch nichts.",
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
                "Next step: approve the reviewed list, then start it.",
                "Nächster Schritt: geprüfte Liste freigeben, dann starten.",
            ),
        ),
        (
            "Esc",
            t("Back or cancel the review", "Zurück oder Prüfung abbrechen"),
        ),
    ]
}

fn key_badge(keys: &str) -> View {
    let c = colors();
    row()
        .rounded(6.)
        .min_h(26.)
        .bg(rgb(c.elevated))
        .items_center()
        .px(space::RELATED)
        .shrink_0()
        .child(
            text(keys.to_owned())
                .text_size(scaled_font(12.))
                .font_weight(500)
                .text_color(rgb(c.secondary)),
        )
}

fn copy(label: impl Into<String>) -> View {
    text(label.into())
        .text_wrap(true)
        .text_size(scaled_font(14.))
        .line_height(scaled_font(22.))
        .text_color(rgb(colors().secondary))
}

fn question(
    key: usize,
    label: &str,
    expanded: &Signal<Option<usize>>,
    shown: Option<usize>,
) -> View {
    let c = colors();
    let open = shown == Some(key);
    let state = expanded.clone();
    button()
        .id(format!("help-topic-{key}"))
        .accessible_label(label)
        .flex_row()
        .w_full()
        .min_h(52.)
        .items_center()
        .gap(space::GROUP)
        .py(space::RELATED)
        .px(0.)
        .border(0.)
        .bg(rgba(0))
        .expanded_when(move || open)
        .hover(move |s| s.bg(rgb(c.hover)))
        .focus(move |s| s.outline(2., rgb(c.accent)).outline_offset(-2.))
        .child(
            copy(label)
                .text_color(rgb(c.primary))
                .font_weight(500)
                .text_size(scaled_font(15.))
                .grow()
                .flex_basis(0.)
                .min_w(0.),
        )
        .child(icon(
            if open { "chevron-up" } else { "chevron-down" },
            c.muted,
            18.,
        ))
        .on_click(move || {
            state.set(if open { None } else { Some(key) });
        })
}

struct Guide {
    title: String,
    body: String,
}

fn guides(module_ids: &[&str]) -> Vec<Guide> {
    let mut guides = Vec::new();
    let mut seen = std::collections::HashSet::new();
    if let Ok(index) = wcleaner_help::HelpIndex::embedded() {
        for id in module_ids {
            for topic in index.for_module(id) {
                if seen.insert(&topic.document) {
                    let content = wcleaner_help::document_text(&topic.document).unwrap_or_default();
                    guides.push(Guide {
                        title: topic.title.clone(),
                        body: format!("{}\n\n{content}", topic.summary),
                    });
                }
            }
        }
    }
    guides
}

fn matches(query: &str, fields: &[&str]) -> bool {
    query.is_empty() || fields.iter().any(|s| s.to_lowercase().contains(query))
}

struct Contents {
    lang: String,
    module: DesktopModule,
    guides: Vec<Guide>,
    expanded: Signal<Option<usize>>,
}

impl Contents {
    fn render(&self, raw: String, shown: Option<usize>) -> View {
        let c = colors();
        let language = self.lang.as_str();
        let t = |en: &'static str, de: &'static str| phrase(language, en, de);
        let query = raw.trim().to_lowercase();
        let section = active_label(language, &self.module);
        let [topic, a, b, d] = steps(&self.module, language);
        let mut body = column().w_full().gap(space::SECTION);
        let mut found = false;
        if matches(&query, &[&section, topic, a, b, d]) {
            found = true;
            let mut intro = column()
                .w_full()
                .gap(space::GROUP)
                .child(caption(section).text_color(rgb(c.accent)))
                .child(heading(topic, 21.).text_wrap(true));
            for (i, step) in [a, b, d].into_iter().enumerate() {
                intro = intro.child(
                    row()
                        .w_full()
                        .gap(space::GROUP)
                        .items_start()
                        .child(
                            div()
                                .size(scaled_font(24.), scaled_font(24.))
                                .shrink_0()
                                .rounded(scaled_font(12.))
                                .bg(rgb(c.accent_soft))
                                .items_center()
                                .justify_center()
                                .child(
                                    text((i + 1).to_string())
                                        .text_size(scaled_font(13.))
                                        .font_weight(600)
                                        .text_color(rgb(c.accent)),
                                ),
                        )
                        .child(copy(step).grow().min_w(0.).flex_basis(0.)),
                );
            }
            body = body.child(intro);
        }
        let mut questions = column().w_full().child(rule());
        let mut has_questions = false;
        for (i,(title,answer)) in [
            (t("Why is a file protected?", "Warum ist eine Datei geschützt?"),
             t("WCleaner skips system files, shared data and items whose ownership cannot be verified. They are not part of cleanup.",
               "WCleaner überspringt Systemdateien, gemeinsam genutzte Daten und Einträge mit unklarer Zuordnung.")),
            (t("Can I restore deleted files?", "Kann ich gelöschte Dateien wiederherstellen?"),
             t("Junk files are deleted for good and can't be restored. For leftovers and other changes, check Backup Manager for a verified recovery point. Not every removal can be undone.",
               "Junk-Dateien werden endgültig gelöscht. Für Rückstände und andere Änderungen suche im Sicherungsmanager einen geprüften Wiederherstellungspunkt. Nicht jeder Vorgang ist umkehrbar.")),
            (t("What does unelevated mean?", "Was bedeutet „ohne erhöhte Rechte“?"),
             t("WCleaner uses your current Windows permissions. Windows asks for administrator rights only when a change needs them, such as uninstalling a program or changing a service.",
               "WCleaner verwendet deine aktuellen Windows-Rechte. Windows fragt nur nach Administratorrechten, wenn eine Änderung sie braucht, etwa beim Deinstallieren oder bei Diensten.")),
        ].into_iter().enumerate() {
            if !matches(&query,&[title,answer]) { continue; }
            has_questions = true;
            questions = questions.child(question(i,title,&self.expanded,shown));
            if shown == Some(i) {
                questions = questions.child(copy(answer).w_full().pb(space::PANEL));
            }
            questions = questions.child(rule());
        }
        if has_questions {
            found = true;
            body = body.child(questions);
        }
        let heading_label = t("Keyboard shortcuts", "Tastenkürzel");
        let mut keys = column()
            .w_full()
            .gap(space::GROUP)
            .child(heading(heading_label, 18.).text_wrap(true));
        let mut has_keys = false;
        let mut more = column().w_full().child(rule());
        const EXTRA: usize = 3;
        for (i, (chord, description)) in shortcuts(language).into_iter().enumerate() {
            if !matches(&query, &[heading_label, chord, description]) {
                continue;
            }
            has_keys = true;
            let shortcut = row()
                .w_full()
                .items_center()
                .gap(space::RELATED)
                .flex_wrap()
                .child(
                    copy(description)
                        .grow()
                        .flex_basis(0.)
                        .min_w(scaled_font(100.)),
                )
                .child(key_badge(chord));
            if i < 3 || !query.is_empty() {
                keys = keys.child(shortcut);
            } else if shown == Some(EXTRA) {
                more = more.child(shortcut);
            }
        }
        if has_keys {
            found = true;
            body = body.child(keys);
        }
        let extra = t("All keyboard shortcuts", "Alle Tastenkürzel");
        if query.is_empty() {
            more = column()
                .w_full()
                .gap(space::GROUP)
                .child(question(EXTRA, extra, &self.expanded, shown))
                .child(more.gap(space::GROUP));
        }
        for (i, guide) in self.guides.iter().enumerate() {
            if !matches(&query, &[&guide.title, &guide.body]) {
                continue;
            }
            found = true;
            let id = EXTRA + 1 + i;
            more = more.child(question(id, &guide.title, &self.expanded, shown));
            if shown == Some(id) {
                more = more.child(copy(&guide.body).w_full().pb(space::PANEL));
            }
            more = more.child(rule());
        }
        let licenses = t("Fonts and icon licenses", "Schrift- und Symbollizenzen");
        if matches(&query, &[licenses, "Geist Inter Lucide"]) {
            found = true;
            more = more.child(question(usize::MAX, licenses, &self.expanded, shown));
            if shown == Some(usize::MAX) {
                for terms in [
                    include_str!("precision/LICENSE-lucide"),
                    include_str!("precision/LICENSE-sweep"),
                ] {
                    more = more.child(
                        copy(terms)
                            .w_full()
                            .text_size(scaled_font(12.))
                            .line_height(scaled_font(18.)),
                    );
                }
            }
        }
        if !found {
            return body
                .child(copy(tr(language, "help.no-topics")).role(zgx::semantics::Role::Status));
        }
        body.child(more)
    }
}

pub fn help_panel(
    module_ids: &[&str],
    module: &DesktopModule,
    open: Signal<bool>,
    scroll_offset: Signal<f32>,
    language: &str,
) -> View {
    let module = module.clone();
    let docs = guides(module_ids);
    let lang = language.to_owned();
    component(move |cx| {
        let c = colors();
        let t = |en: &'static str, de: &'static str| phrase(&lang, en, de);
        let label = t("Help", "Hilfe");
        let hint = t("Search help topics", "Hilfethemen durchsuchen");
        const MAX_WIDTH: f32 = 548.;
        let query = cx.state(String::new());
        let expanded = cx.state(None);
        let search = query.clone();
        let reveal = crate::motion::Reveal::new(cx, open.clone());
        let phase = reveal.fraction.clone();
        let interactive = reveal.fraction.clone();
        let usable = open.clone();
        let dismiss = open.clone();
        let close = open.clone();
        let backdrop = open.clone();
        let presented = reveal.present.clone();
        let reset = scroll_offset.clone();
        let contents = Contents {
            module,
            lang: lang.clone(),
            guides: docs,
            expanded: expanded.clone(),
        };
        let title = row()
            .w_full()
            // The title's right edge still belongs to the native caption,
            // including when this drawer occupies the whole client height.
            .pr(space::CAPTION_BUTTONS - space::LARGE)
            .shrink_0()
            .min_h(44.)
            .gap(space::GROUP)
            .items_center()
            .child(icon("circle-question-mark", c.accent, 26.))
            .child(heading(label, 28.).grow().min_w(0.).text_wrap(true))
            .child(key_badge("Esc"))
            .child(
                button()
                    .accessible_label(tr(&lang, "help.close"))
                    .shortcut("Esc")
                    .size(36., 36.)
                    .items_center()
                    .justify_center()
                    .rounded(8.)
                    .border(0.)
                    .bg(rgba(0))
                    .hover(move |s| s.bg(rgb(c.hover)))
                    .focus(move |s| s.outline(2., rgb(c.accent)).outline_offset(-2.))
                    .child(icon("x", c.primary, 20.))
                    .on_click(move || {
                        close.set(false);
                    }),
            );
        let editor = row()
            .relative()
            .w_full()
            .shrink_0()
            .items_center()
            .child(
                text_input(hint, query)
                    .id("help-search")
                    .placeholder(hint)
                    .w_full()
                    .min_w(0.)
                    .h(scaled_font(30.).max(44.))
                    .text_size(scaled_font(14.))
                    .pl(space::SECTION * 2.)
                    .pr(space::GROUP)
                    .rounded(10.)
                    .border(1.)
                    .text_color(rgb(c.primary))
                    .placeholder_color(rgb(c.muted))
                    .bg(rgb(c.elevated))
                    .border_color(rgb(c.strong))
                    .focus(move |s| s.border_color(rgb(c.accent))),
            )
            .child(icon("search", c.muted, 18.).absolute().left(space::GROUP));
        let mut prior = String::new();
        let body = scroll(scroll_offset)
            .w_full()
            .min_h(0.)
            .grow()
            .flex_basis(0.)
            .scrollbar_style(crate::precision::rail())
            .overscroll_contain()
            .child(switch_keeping_focus(
                move || (search.get(), expanded.get()),
                move |(raw, shown), _| {
                    if prior != raw {
                        reset.set(0.);
                        prior.clone_from(&raw);
                    }
                    contents.render(raw, shown)
                },
            ));
        let footer = row()
            .w_full()
            .min_h(28.)
            .shrink_0()
            .items_center()
            .gap(space::RELATED)
            .child(icon("wifi-off", c.muted, 16.))
            .child(
                copy(t(
                    "Help is available offline.",
                    "Die Hilfe ist offline verfügbar.",
                ))
                .text_color(rgb(c.muted))
                .text_size(scaled_font(13.))
                .grow()
                .min_w(0.),
            );
        let panel = column()
            .id("help-panel-content")
            .w_full()
            .h_full()
            .p(space::LARGE)
            .gap(space::SECTION)
            .child(title)
            .child(editor)
            .child(body)
            .child(footer);
        let viewport = cx.try_service::<crate::precision::Viewport>();
        modal(label, reveal.present)
            .id("help-drawer")
            .lazy()
            // The dialog itself takes focus until its controls have fully arrived.
            .autofocus(false)
            .modal_placement(ModalPlacement {
                x: PlacementEdge::End,
                y: PlacementEdge::Start,
                insets: [0.; 4],
            })
            .reactive_style(move || {
                let (w, h) = viewport
                    .as_ref()
                    .map(|v| v.0.get())
                    .filter(|(w, h)| *w > 0. && *h > 0.)
                    .unwrap_or((MAX_WIDTH, 900.));
                // Use the shell's measured width, not a percentage of the
                // shrink-wrapped position node whose size comes from us.
                let width = w.min(MAX_WIDTH);
                Styles::new()
                    .w(width)
                    .max_w(width)
                    .h(h)
                    .max_h(h)
                    .translate(width * (1. - phase.get()), 0.)
            })
            .p(0.)
            .gap(0.)
            .bg(rgb(c.sidebar))
            .rounded(0.)
            .border_edges(Insets {
                left: 1.,
                ..Default::default()
            })
            .border_color(rgb(c.border))
            .overflow_hidden()
            .on_dismiss(move || {
                // Native backdrop and accessibility dismissal set the portal's
                // flag just before this callback, during the same event. Keep the
                // scope until the exit finishes rather than exposing the page.
                backdrop.set(false);
                if reveal.fraction.with_untracked(|x| *x > 0.) {
                    presented.set(true);
                }
            })
            .on_event(move |cx| {
                if cx.phase == EventPhase::Bubble {
                    return;
                }
                match cx.event {
                    InputEvent::KeyDown {
                        key: Key::Function(1),
                        repeat: false,
                        ..
                    } => {
                        dismiss.update(|requested| *requested = !*requested);
                    }
                    InputEvent::KeyDown {
                        key: Key::Escape, ..
                    } => {
                        dismiss.set(false);
                    }
                    _ => return,
                }
                cx.prevent_default();
                cx.stop_propagation();
            })
            .child(crate::motion::gated_input(
                panel,
                move || usable.get() && interactive.get() == 1.,
                true,
            ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn help_contains_steps_and_embedded_guides_for_each_module() {
        use DesktopModule::*;
        for module in [
            Home,
            JunkFiles,
            Programs,
            Hunter,
            WindowsApps,
            BrowserCleaner,
            BrowserExtensions,
            Autoruns,
            Tools,
            TraceLogs,
            Backups,
            OperationHistory,
            Settings,
        ] {
            let topics = guides(crate::module_help_ids(&module));
            assert!(!topics.is_empty(), "{module:?}");
            for lang in ["en", "de"] {
                assert!(steps(&module, lang).iter().all(|text| !text.is_empty()));
                assert!(matches("f5", &[shortcuts(lang)[2].0]));
            }
        }
    }
}
