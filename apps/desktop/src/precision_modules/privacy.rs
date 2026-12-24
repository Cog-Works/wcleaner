//! The platter and rows select a review set. The existing browser executor
//! authorizes exactly one profile/category, never the whole visual selection.
//! Leave further decisions to a fresh inventory after that operation.
use super::clean::{RESULT_LIMIT, fresh_marker, selected_at, selection_row};
use super::*;
use std::{
    cell::Cell,
    collections::{BTreeMap, BTreeSet},
    rc::Weak,
};

fn category_key(entry: &BrowserPrivacyRow, revision: u64) -> String {
    format!(
        "precision:{revision}:privacy:{:?}",
        (
            &entry.browser,
            &entry.profile_id,
            entry.category,
            &entry.path
        )
    )
}

fn cleanable(entry: &BrowserPrivacyRow) -> bool {
    !entry.browser_running
        && entry.entries > 0
        && !entry.profile_id.trim().is_empty()
        && !entry.browser.trim().is_empty()
        && !entry.category.trim().is_empty()
        && !entry.path.trim().is_empty()
}

fn category_id(entry: &BrowserPrivacyRow) -> (String, String, String) {
    (
        entry.browser.to_ascii_lowercase(),
        entry.profile_id.to_ascii_lowercase(),
        entry.category.to_ascii_lowercase(),
    )
}

fn review_candidates(rows: &[BrowserPrivacyRow], query: &str) -> (Vec<usize>, Vec<bool>) {
    // The executor resolves by browser, profile and category rather than path.
    // Ambiguous duplicates are read-only, even if a search hides one of them.
    let mut counts = BTreeMap::new();
    for row in rows {
        *counts.entry(category_id(row)).or_insert(0usize) += 1;
    }
    rows.iter()
        .enumerate()
        .filter(|(_, e)| {
            query.is_empty()
                || e.browser.to_lowercase().contains(query)
                || e.profile_id.to_lowercase().contains(query)
                || e.category.to_lowercase().contains(query)
                || e.path.to_lowercase().contains(query)
        })
        .take(RESULT_LIMIT)
        .map(|(i, e)| (i, cleanable(e) && counts[&category_id(e)] == 1))
        .unzip()
}

#[derive(Clone, PartialEq, Eq)]
struct CategoryReview {
    generation: u64,
    keys: Vec<(usize, String)>,
}

struct Picker {
    rows: Rc<Vec<BrowserPrivacyRow>>,
    visible: Vec<usize>,
    eligible: Vec<bool>,
    selected: Signal<Vec<bool>>,
    revision: u64,
    review: Signal<Option<CategoryReview>>,
    generation: Cell<u64>,
    mounted: Weak<()>,
    exec: Option<Rc<DesktopExec>>,
    language: String,
}

impl Picker {
    fn entry(&self, index: usize) -> &BrowserPrivacyRow {
        &self.rows[self.visible[index]]
    }

    fn available(&self) -> bool {
        self.mounted.upgrade().is_some()
            && self.exec.as_ref().is_some_and(|e| {
                !e.running.with_untracked(|v| *v)
                    && e.data.with_untracked(|d| {
                        d.revision == self.revision && Rc::ptr_eq(&d.privacy_rows, &self.rows)
                    })
            })
    }

    fn toggle(&self, index: usize) {
        if !self.available() || !self.eligible.get(index).copied().unwrap_or(false) {
            return;
        }
        self.review.set(None);
        self.selected
            .update(|selected| selected[index] = !selected[index]);
    }

    fn keys(&self) -> Vec<(usize, String)> {
        self.selected.with_untracked(|mask| {
            mask.iter()
                .enumerate()
                .filter(|(i, checked)| **checked && self.eligible[*i])
                .map(|(i, _)| (i, category_key(self.entry(i), self.revision)))
                .collect()
        })
    }

    fn begin(&self) {
        if !self.available() || self.review.with_untracked(Option::is_some) {
            return;
        }
        let keys = self.keys();
        if keys.is_empty() {
            return;
        }
        let generation = self.generation.get().wrapping_add(1);
        self.generation.set(generation);
        self.review.set(Some(CategoryReview { generation, keys }));
    }

    fn approve(&self, index: usize, generation: u64) {
        let Some(worker) = &self.exec else { return };
        if !self.available() || !self.eligible.get(index).copied().unwrap_or(false) {
            return;
        }
        let selected = self.keys();
        let valid = self.review.with_untracked(|review| {
            review.as_ref().is_some_and(|r| {
                r.generation == generation
                    && r.keys == selected
                    && r.keys.iter().any(|(i, _)| *i == index)
            })
        });
        if !valid {
            return;
        }
        let target = self.entry(index).clone();
        if !cleanable(&target) {
            return;
        }
        self.review.set(None);
        spawn_autoruns_operation(
            worker,
            format!(
                "Cleaning {} {} for {}...",
                target.browser, target.category, target.profile_id
            ),
            move || {
                execute_browser_privacy_cleanup(
                    target.browser,
                    target.profile_id,
                    target.category.into(),
                )
            },
        );
    }

    fn counts(&self) -> (usize, usize, u64) {
        self.selected.with(|selected| {
            let mut profiles = BTreeSet::new();
            let mut count = 0;
            let mut bytes = 0u64;
            for (index, checked) in selected.iter().enumerate() {
                if *checked {
                    let e = self.entry(index);
                    count += 1;
                    profiles.insert((&e.browser, &e.profile_id));
                    bytes = bytes.saturating_add(e.reclaimable_bytes);
                }
            }
            (count, profiles.len(), bytes)
        })
    }

    fn selectable(self: &Rc<Self>, index: usize) -> View {
        let c = colors();
        let e = self.entry(index);
        let enabled = self.eligible[index] && self.exec.is_some();
        let watch = self.selected.clone();
        let state = self.selected.clone();
        let change = self.clone();
        let running = self.exec.as_ref().map(|e| e.running.clone());
        let name = format!("{}  ·  {}", e.browser, e.profile_id);
        let status = if e.browser_running {
            tr(&self.language, "browser.running-blocked")
        } else if !self.eligible[index] {
            copy(&self.language, "Review only", "Nur prüfen").to_owned()
        } else {
            tr(&self.language, "browser.not-running")
        };
        let detail = format!(
            "{}   ·   {}   ·   {status}",
            e.category,
            trf(
                &self.language,
                "history.items-word",
                &[&e.entries.to_string()]
            )
        );
        let bytes = size(e.reclaimable_bytes);
        selection_row(format!("{name} · {detail} · {} · {bytes}", e.path))
            .id(format!("privacy-row-{index}"))
            .w_full()
            .min_h(122.)
            .role(zgx::semantics::Role::CheckBox)
            .checked_when(move || selected_at(&watch, index))
            .disabled_when(move || !enabled || running.as_ref().is_some_and(Signal::get))
            .on_click(move || change.toggle(index))
            .child(switch(
                move || selected_at(&state, index),
                fresh_marker(enabled),
            ))
            .child(glyph_tile("globe", index, 44.).when_container(narrow(580.), |s| s.hidden()))
            .child(identity().child(title(name)).child(
                note(detail).text_size(scaled_font(14.)).text_color(rgb(
                    if !self.eligible[index] {
                        c.caution
                    } else {
                        c.secondary
                    },
                )),
            ))
            .child(title(bytes).text_size(scaled_font(14.)).shrink_0())
            .tooltip(e.path.clone())
    }

    fn confirmation(self: &Rc<Self>, index: usize, generation: u64) -> View {
        let e = self.entry(index);
        let name = format!("{} · {} · {}", e.browser, e.profile_id, e.category);
        let caption = format!(
            "{}  ·  {}",
            tr(&self.language, "browser.confirm-cleanup"),
            size(e.reclaimable_bytes)
        );
        let approve = self.clone();
        column()
            .w_full()
            .py(space::PANEL)
            .gap(space::GROUP)
            .child(title(name.clone()))
            .child(note(e.path.clone()))
            .child(
                cluster().child(
                    crate::precision::danger_control(&caption)
                        .child(icon("trash-2", colors().on_accent(), 17.))
                        .child(text(caption.clone()).text_wrap(true))
                        .id(format!("privacy-confirm-{index}"))
                        .accessible_label(format!("{caption} · {name} · {}", e.path))
                        .on_click(move || approve.approve(index, generation)),
                ),
            )
    }

    fn list(self: &Rc<Self>, review: Option<CategoryReview>, query: &str) -> View {
        let c = colors();
        let language = self.language.as_str();
        let review_mode = review.is_some();
        let title = if review_mode {
            copy(language, "Review cleanup", "Bereinigung prüfen")
        } else {
            copy(language, "Browser profiles", "Browserprofile")
        };
        let rows: Vec<_> = if let Some(review) = review {
            review
                .keys
                .into_iter()
                .map(|(i, _)| self.confirmation(i, review.generation))
                .collect()
        } else {
            (0..self.visible.len())
                .map(|i| self.selectable(i))
                .collect()
        };
        let rows: Vec<_> = rows
            .into_iter()
            .map(|v| column().w_full().child(v).child(line()))
            .collect();
        let stat = self.clone();
        let total = self.visible.len();
        let unit = copy(language, "selected", "ausgewählt").to_owned();
        let hint = if review_mode {
            copy(
                language,
                "Confirm one category at a time. A new scan clears this review.",
                "Jeweils eine Kategorie bestätigen. Ein neuer Scan beendet die Prüfung.",
            )
        } else {
            copy(
                language,
                "Clearing site data can sign you out. Review multiple categories; confirm one at a time.",
                "Das Löschen von Websitedaten kann Sie abmelden. Mehrere Kategorien prüfen und einzeln bestätigen.",
            )
        };
        column()
            .w_full()
            .child(
                cluster()
                    .w_full()
                    .min_h(62.)
                    .child(headline(title, 21.))
                    .child(div().grow())
                    .child(
                        text_signal(move || format!("{} / {total} {unit}", stat.counts().0))
                            .text_size(scaled_font(13.))
                            .text_color(rgb(c.secondary)),
                    ),
            )
            .child(line())
            .child(if rows.is_empty() {
                records(rows, query, language)
            } else {
                // At most a few rows per profile. The page scrolls, so a
                // second scroll area here only hid some of them.
                column().w_full().children_vec(rows)
            })
            .child(notice("shield-check", c.safe, hint))
    }

    fn footer(self: &Rc<Self>, reviewing: bool) -> View {
        let c = colors();
        let lang = self.language.as_str();
        let label = copy(lang, "Review cleanup", "Bereinigung prüfen").to_owned();
        let choice = self.clone();
        let idle = self.clone();
        let bytes = self.clone();
        let stat = self.clone();
        let language = self.language.clone();
        let action_button = if reviewing {
            action(copy(lang, "Cancel", "Abbrechen"))
                .id("privacy-cancel")
                .min_h(48.)
                .on_click(move || {
                    choice.review.set(None);
                })
        } else {
            control(&label, true)
                .id("privacy-review")
                .min_h(48.)
                .px(space::PAGE)
                .disabled_when(move || {
                    idle.counts().0 == 0 || idle.exec.as_ref().is_none_or(|e| e.running.get())
                })
                .on_click(move || choice.begin())
                .child(icon("trash-2", c.on_accent(), 17.))
                .child(
                    text_signal(move || format!("{label}  ·  {}", size(bytes.counts().2)))
                        .text_wrap(true)
                        .font_weight(600)
                        .text_size(scaled_font(14.)),
                )
        };
        let subtitle = if reviewing {
            copy(
                lang,
                "Only the category you confirm will be cleaned.",
                "Nur die bestätigte Kategorie wird bereinigt.",
            )
        } else {
            copy(
                lang,
                "Close the selected browsers before cleanup.",
                "Schließen Sie die ausgewählten Browser vor der Bereinigung.",
            )
        };
        cleanup_footer(
            identity()
                .child(
                    text_signal(move || {
                        let (count, profiles, _) = stat.counts();
                        if count == 0 {
                            copy(
                                &language,
                                "No category selected",
                                "Keine Kategorie ausgewählt",
                            )
                            .to_owned()
                        } else {
                            format!(
                                "{}: {profiles}   ·   {}: {count}",
                                copy(&language, "Profiles", "Profile"),
                                copy(&language, "Categories selected", "Ausgewählte Kategorien")
                            )
                        }
                    })
                    .text_size(scaled_font(17.))
                    .font_weight(500)
                    .text_color(rgb(c.primary))
                    .text_wrap(true),
                )
                .child(note(subtitle)),
            action_button,
        )
    }
}

pub(crate) fn browser_privacy_list(
    rows: Rc<Vec<BrowserPrivacyRow>>,
    search: &str,
    exec: Option<Rc<DesktopExec>>,
    _armed_clean: Signal<Option<String>>,
    language: &str,
    offset: Signal<f32>,
) -> View {
    let language = language.to_owned();
    let query = search.to_owned();
    component(move |cx| {
        let c = colors();
        let language = language.as_str();
        let (visible, eligible) = review_candidates(&rows, &query);
        let revision = exec
            .as_ref()
            .map_or(0, |worker| worker.data.with_untracked(|data| data.revision));
        let sizes: Vec<u64> = visible.iter().map(|&i| rows[i].reclaimable_bytes).collect();
        let total = sizes.iter().copied().fold(0u64, u64::saturating_add);
        let profiles = visible
            .iter()
            .map(|&i| (&rows[i].browser, &rows[i].profile_id))
            .collect::<BTreeSet<_>>()
            .len();
        let selected = cx.state(vec![false; visible.len()]);
        let review = cx.state(None::<CategoryReview>);
        // Busy transitions need not change the inventory revision on a failed
        // operation. Never revive the review when a busy period ends.
        if let Some(worker) = &exec {
            let running = worker.running.clone();
            let pending = review.clone();
            cx.retain(cx.runtime().effect(move || {
                if running.get() {
                    pending.set(None);
                }
            }));
        }
        // Unmount on query, route, generation or context change invalidates
        // every handler, even an event queued for a previously mounted row.
        let lifetime = Rc::new(());
        let mounted = Rc::downgrade(&lifetime);
        cx.retain(lifetime);
        let picker = Rc::new(Picker {
            rows,
            visible,
            eligible,
            selected: selected.clone(),
            review: review.clone(),
            generation: Cell::new(0),
            revision,
            mounted,
            exec: exec.clone(),
            language: language.to_owned(),
        });
        let chart = picker.clone();
        let toggle: Rc<dyn Fn(usize)> = Rc::new(move |i| chart.toggle(i));
        let dial_label = copy(language, "Selected", "Ausgewählt").to_owned();
        let platter = sector_card(
            instrument(448., move |diameter| {
                crate::motion::platter(
                    diameter,
                    sizes.clone(),
                    (0..sizes.len()).collect(),
                    selected.clone(),
                    &dial_label,
                    Some(toggle.clone()),
                )
            }),
            cluster()
                .grow()
                .justify_center()
                .child(icon("globe", c.muted, 20.))
                .child(
                    note(format!(
                        "{} · {profiles} {}",
                        size(total),
                        copy(language, "profiles shown", "Profile angezeigt")
                    ))
                    .text_size(scaled_font(15.)),
                ),
        );
        let list = picker.clone();
        let reviewing = review.clone();
        let profiles = split_body().child(switch(
            move || reviewing.get(),
            move |state, _| list.list(state, &query),
        ));
        let mut content = stack().child(split().child(platter).child(profiles));
        if exec.is_none() {
            content = content.child(note(tr(language, "status.worker-offline")));
        }
        content = content.child(switch(
            move || review.with(Option::is_some),
            move |yes, _| picker.footer(yes),
        ));
        page(
            copy(
                language,
                "Choose which browser data to clear in each profile.",
                "Wählen Sie pro Profil aus, welche Browserdaten gelöscht werden sollen.",
            ),
            None,
            offset,
            content,
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn privacy_selection_separates_profiles_generations_and_paths() {
        let mut row = BrowserPrivacyRow {
            browser: "Firefox".into(),
            profile_id: "a".into(),
            category: "cookies",
            path: "p".into(),
            entries: 1,
            reclaimable_bytes: 31,
            browser_running: false,
        };
        let key = category_key(&row, 1);
        assert!(cleanable(&row));
        assert_ne!(key, category_key(&row, 2));
        row.profile_id = "b".into();
        assert_ne!(key, category_key(&row, 1));
        row.profile_id = "a".into();
        row.path = "q".into();
        assert_ne!(key, category_key(&row, 1));
        row.entries = 0;
        assert!(!cleanable(&row));
        row.entries = 1;
        row.browser_running = true;
        assert!(!cleanable(&row));
    }

    #[test]
    fn ambiguities_in_unfiltered_inventory_are_not_actionable() {
        let row = BrowserPrivacyRow {
            browser: "Edge".into(),
            profile_id: "Default".into(),
            category: "cache",
            path: r"C:\Temp\visible".into(),
            entries: 2,
            reclaimable_bytes: 2,
            browser_running: false,
        };
        let mut hidden = row.clone();
        hidden.path = "B".into();
        let (_, mask) = review_candidates(&[row.clone(), hidden], "visible");
        assert_eq!(mask, vec![false]);
        let mut distinct = row.clone();
        distinct.profile_id = "Other".into();
        let (_, mask) = review_candidates(&[row, distinct], "");
        assert_eq!(mask, vec![true, true]);
    }
}
