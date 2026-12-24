use super::*;

fn popup(title: &str, anchor: View, body: View, size: f32) -> View {
    let title = title.to_owned();
    let c = colors();
    component(move |cx| {
        let opened = cx.state(false);
        let toggle = opened.clone();
        popover(
            title.clone(),
            opened,
            anchor
                .on_click(move || {
                    toggle.update(|v| *v = !*v);
                })
                .tooltip(title.clone()),
        )
        .lazy()
        .w(size)
        .max_h(400.)
        .bg(rgb(c.surface))
        .text_color(rgb(c.primary))
        .border(1.)
        .border_color(rgb(c.strong))
        .rounded(12.)
        .child(
            scroll(cx.state(0.))
                .w_full()
                .max_h(396.)
                .scrollbar(true)
                .scrollbar_style(crate::precision::rail())
                .child(body),
        )
    })
}

fn glyph_button(label: &str, glyph: &str, ink: u32) -> View {
    control(label, false)
        .min_h(scaled_font(28.).max(32.))
        .min_w(32.)
        .p(0.)
        .px(space::RELATED)
        .bg(rgba(0))
        .border(0.)
        .child(icon(glyph, ink, 16.))
}

fn pill(label: impl Into<String>, active: bool, segmented: bool) -> View {
    let label = label.into();
    let c = colors();
    let (fg, bg, edge) = match (active, segmented) {
        (true, true) => (c.primary, c.selected, c.selected),
        (true, false) => (c.accent, c.accent_soft, c.accent),
        (false, true) => (c.secondary, c.panel, c.border),
        (false, false) => (c.secondary, c.surface, c.border),
    };
    control(&label, false)
        .px(if segmented {
            space::GROUP
        } else {
            space::RELATED
        })
        .py(0.)
        .rounded(6.)
        .min_h(scaled_font(30.).max(30.))
        .selected_when(move || active)
        .bg(c.fill(bg))
        .border(if segmented { 0. } else { 1. })
        .border_color(rgb(edge))
        .hover(move |s| s.bg(c.fill(if active { bg } else { c.hover })))
        .active(move |s| s.bg(c.fill(if active { bg } else { c.selected })))
        .child(
            text(label)
                .text_color(rgb(fg))
                .font_weight(500)
                .text_size(scaled_font(13.)),
        )
}

// Hidden selections survive a filter. They must not cause Export to leak
// other programs (or silently fall back to exporting the full projection).
fn export_rows(
    projection: &InventoryProjection,
    selected_only: bool,
) -> impl Iterator<Item = &InventoryRow> {
    visible_rows(projection).filter(move |item| !selected_only || item.selected)
}

impl Programs {
    fn export_control(
        &self,
        projection: &Rc<InventoryProjection>,
        state: &InventoryViewState,
    ) -> View {
        let c = colors();
        let lang = &self.language;
        let export = self.t("Export", "Export");
        let anchor = glyph_button(export, "download", c.secondary);
        let selected_only = !state.selected_ids.is_empty();
        let Some(exec) = self.exec.clone() else {
            return anchor.disabled(true);
        };
        let columns = exec
            .export_visible_columns
            .get()
            .then(|| state.visible_columns.clone());
        let snapshot = projection.clone();
        let language = self.language.clone();
        let visible = if selected_only {
            export_rows(projection, true).count()
        } else {
            projection.visible_entries
        };
        let scope = if selected_only {
            self.t("Selected and visible", "Ausgewählt und sichtbar")
        } else {
            self.t("All visible programs", "Alle sichtbaren Programme")
        };
        // Do not copy a large snapshot on every keystroke.
        let buttons = component(move |_| {
            let snap = crate::list_export::Snapshot::Programs(
                export_rows(&snapshot, selected_only).cloned().collect(),
                columns,
            );
            crate::list_export::controls(exec, snap, &language)
        });
        let body = column()
            .w_full()
            .p(space::PANEL)
            .gap(space::GROUP)
            .child(caption(tr(lang, "export.programs")))
            .child(
                text(format!("{scope}: {visible}"))
                    .text_size(scaled_font(13.))
                    .text_wrap(true),
            )
            .child(buttons);
        popup(export, anchor.disabled(visible == 0), body, 352.)
    }

    /// Tick everything in view, with the count next to it.
    fn select_all(&self, projection: &InventoryProjection, state: &InventoryViewState) -> View {
        let c = colors();
        let ids = visible_rows(projection)
            .map(|item| item.entry.stable_id.clone())
            .collect::<Vec<_>>();
        let all = ids.len();
        let count = ids
            .iter()
            .filter(|id| state.selected_ids.contains(*id))
            .count();
        let every = all > 0 && count == all;
        let label = if every {
            self.t("Deselect visible", "Sichtbare abwählen").to_owned()
        } else {
            tr(&self.language, "programs.select-visible")
        };
        let summary = phrase(
            &self.language,
            &format!("{count} of {all} selected"),
            &format!("{count} von {all} ausgewählt"),
        )
        .to_owned();
        let check = super::table::check(label, every, count > 0 && !every);
        row()
            .items_center()
            .gap(space::GROUP)
            .shrink_0()
            .child(self.change(check, false, move |s| {
                if every {
                    for id in &ids {
                        s.selected_ids.remove(id);
                    }
                } else {
                    s.select_ids(ids.iter().cloned());
                }
            }))
            .child(
                text(summary)
                    .id("program-count")
                    .text_size(scaled_font(13.))
                    .text_color(rgb(c.secondary)),
            )
    }

    fn sort_control(&self, state: &InventoryViewState) -> View {
        use InventorySortDirection::{Ascending, Descending};
        let c = colors();
        let choices = [
            (
                self.t("Largest first", "Größte zuerst"),
                InventoryColumn::Size,
                Descending,
            ),
            (self.t("Name", "Name"), InventoryColumn::Name, Ascending),
            (
                self.t("Newest first", "Neueste zuerst"),
                InventoryColumn::InstallationDate,
                Descending,
            ),
            (
                self.t("Publisher", "Hersteller"),
                InventoryColumn::Company,
                Ascending,
            ),
        ];
        let current = choices
            .iter()
            .find(|(_, column, way)| *column == state.sort_column && *way == state.sort_direction)
            .map_or_else(
                || column_label(state.sort_column, &self.language),
                |choice| choice.0.to_owned(),
            );
        let title = self.t("Sort programs", "Programme sortieren");
        let anchor = control(format!("{title}: {current}"), false)
            .min_h(scaled_font(28.).max(32.))
            .px(space::RELATED)
            .bg(rgba(0))
            .border(0.)
            .child(icon("arrow-down-wide-narrow", c.secondary, 15.))
            .child(
                text(current)
                    .text_size(scaled_font(13.))
                    .font_weight(500)
                    .text_color(rgb(c.secondary))
                    .when_container(Query::new().max_w(scaled_font(520.)), |s| s.hidden()),
            );
        let mut body = column().w_full().p(space::RELATED).gap(space::TIGHT);
        for (label, column, way) in choices {
            let active = column == state.sort_column && way == state.sort_direction;
            body = body.child(self.change(
                pill(label, active, true).w_full().justify_start(),
                true,
                move |s| {
                    s.sort_column = column;
                    s.sort_direction = way;
                },
            ));
        }
        popup(title, anchor, body, 200.)
    }

    pub(super) fn toolbar(
        &self,
        projection: &Rc<InventoryProjection>,
        state: &InventoryViewState,
        group_input: Signal<String>,
        delta: InventoryMergeSummary,
    ) -> View {
        let c = colors();
        let lang = &self.language;
        let filters = row()
            .items_center()
            .flex_wrap()
            .gap(space::TIGHT)
            .child(self.change(
                pill(
                    self.t("All", "Alle"),
                    !(state.include_system
                        || state.include_hidden
                        || state.new_only
                        || state.updates_only),
                    true,
                ),
                true,
                |s| {
                    s.include_system = false;
                    s.include_hidden = false;
                    s.new_only = false;
                    s.updates_only = false;
                },
            ))
            .child(self.change(
                pill(self.t("New", "Neu"), state.new_only, true),
                true,
                |s| s.new_only = !s.new_only,
            ))
            .child(
                self.change(pill("Updates", state.updates_only, true), true, |s| {
                    s.updates_only = !s.updates_only
                }),
            )
            .child(
                self.change(
                    pill("System", state.include_system, true)
                        .accessible_label(tr(lang, "programs.show-system")),
                    true,
                    |s| s.include_system = !s.include_system,
                ),
            );
        let mut modes = row()
            .items_center()
            .gap(2.)
            .p(2.)
            .rounded(9.)
            .bg(c.fill(c.elevated));
        for (mode, glyph) in [
            (InventoryViewMode::Icons, "layout-grid"),
            (InventoryViewMode::Details, "list-checks"),
            (InventoryViewMode::List, "arrow-down-wide-narrow"),
        ] {
            // The dense list is one more choice in the options menu.
            if mode == InventoryViewMode::List && state.view_mode != mode {
                continue;
            }
            let active = state.view_mode == mode;
            let name = mode_name(mode, lang);
            modes = modes.child(
                self.change(
                    glyph_button(&name, glyph, if active { c.primary } else { c.secondary })
                        .min_h(30.)
                        .size(34., 30.)
                        .selected_when(move || active)
                        .bg(if active { c.fill(c.selected) } else { rgba(0) }),
                    true,
                    move |s| s.view_mode = mode,
                )
                .tooltip(name),
            );
        }
        row()
            .id("programs-toolbar")
            .w_full()
            .min_h(scaled_font(36.).max(52.))
            .shrink_0()
            .items_center()
            .flex_wrap()
            .gap(space::RELATED)
            .px(space::PANEL)
            .py(space::RELATED)
            .child(self.select_all(projection, state))
            .child(div().grow())
            .child(filters)
            .child(
                row()
                    .items_center()
                    .gap(space::TIGHT)
                    .child(self.sort_control(state))
                    .child(self.export_control(projection, state))
                    .child(self.options(state, group_input, delta))
                    .child(modes),
            )
    }

    fn options(
        &self,
        state: &InventoryViewState,
        group_input: Signal<String>,
        delta: InventoryMergeSummary,
    ) -> View {
        let c = colors();
        let language = &self.language;
        let title = self.t("Inventory options", "Ansicht anpassen");
        let anchor = glyph_button(
            title,
            "sliders-horizontal",
            if state.include_hidden {
                c.accent
            } else {
                c.secondary
            },
        );
        let mut customization_row = row().gap(space::RELATED).items_center().flex_wrap().child(
            text_input(self.t("Group name", "Gruppenname"), group_input.clone())
                .placeholder(self.t("Group name", "Gruppenname"))
                .w_full(),
        );
        let assign_group_input = group_input;
        let assign_view_state = self.state.clone();
        let assign_status = self.status.clone();
        customization_row = customization_row.child(
            action(tr(language, "programs.assign-selected")).on_click(move || {
                let group_name =
                    assign_group_input.with_untracked(|value| value.trim().to_string());
                let selected = assign_view_state
                    .with_untracked(|state| state.selected_ids.iter().cloned().collect::<Vec<_>>());
                if selected.is_empty() {
                    assign_status
                        .set("Select one or more programs before assigning a group".into());
                    return;
                }
                if try_mutate_view_state(&assign_view_state, &assign_status, |state| {
                    state.assign_group(&selected, &group_name).map(|_| ())
                }) {
                    assign_group_input.set(String::new());
                }
            }),
        );
        let ungroup_view_state = self.state.clone();
        let ungroup_status = self.status.clone();
        customization_row = customization_row.child(
            action(tr(language, "programs.ungroup-selected")).on_click(move || {
                let selected = ungroup_view_state
                    .with_untracked(|state| state.selected_ids.iter().cloned().collect::<Vec<_>>());
                mutate_view_state(&ungroup_view_state, &ungroup_status, true, |state| {
                    state.ungroup(&selected);
                });
            }),
        );

        let sort = row()
            .gap(space::RELATED)
            .flex_wrap()
            .child(self.change(
                action(format!(
                    "{} {}",
                    tr(language, "programs.sort"),
                    column_label(state.sort_column, language)
                )),
                true,
                |s| s.sort_column = next_sort_column(s.sort_column),
            ))
            .child(self.change(
                action(tr(
                    language,
                    match state.sort_direction {
                        InventorySortDirection::Ascending => "programs.sort-ascending",
                        InventorySortDirection::Descending => "programs.sort-descending",
                    },
                )),
                true,
                |s| {
                    s.sort_direction = match s.sort_direction {
                        InventorySortDirection::Ascending => InventorySortDirection::Descending,
                        InventorySortDirection::Descending => InventorySortDirection::Ascending,
                    }
                },
            ))
            .child(self.change(
                action(format!(
                    "{} {}",
                    tr(language, "programs.group"),
                    group_mode_name(state.group_mode, language)
                )),
                true,
                |s| s.group_mode = next_group_mode(s.group_mode),
            ))
            .child(self.change(
                pill(
                    mode_name(InventoryViewMode::List, language),
                    state.view_mode == InventoryViewMode::List,
                    false,
                ),
                true,
                |s| s.view_mode = InventoryViewMode::List,
            ))
            .child(self.change(
                pill(
                    tr(
                        language,
                        if state.include_hidden {
                            "programs.hidden-shown"
                        } else {
                            "programs.show-hidden"
                        },
                    ),
                    state.include_hidden,
                    false,
                ),
                true,
                |s| s.include_hidden = !s.include_hidden,
            ));
        let mut columns = row().gap(space::RELATED).flex_wrap();
        for col in InventoryColumn::ALL {
            let active = state.visible_columns.contains(&col);
            columns = columns.child(
                self.change(
                    pill(column_label(col, language), active, false)
                        .disabled(col == InventoryColumn::Name),
                    true,
                    move |s| {
                        s.toggle_column(col);
                    },
                ),
            );
        }
        let body = column()
            .w_full()
            .p(space::PANEL)
            .gap(space::GROUP)
            .child(caption(title))
            .child(sort)
            .child(caption(tr(language, "programs.columns")))
            .child(columns)
            .child(caption(
                self.t("Group selected items", "Markierte gruppieren"),
            ))
            .child(customization_row)
            .child(mono(
                format!(
                    "{} +{} / ~{} / −{}",
                    self.t("Last refresh", "Letzte Aktualisierung"),
                    delta.added,
                    delta.changed,
                    delta.removed
                ),
                11.,
                c.muted,
            ));
        popup(title, anchor, body, 412.)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_filter_cannot_silently_widen_a_selected_export() {
        let apps = [
            super::super::tests::entry("chosen"),
            super::super::tests::entry("different"),
        ];
        let mut state = initial_state(InventoryViewState::default());
        state.toggle_selected("chosen");
        let filtered = project_inventory(&state, &apps, &BTreeMap::new(), "different", 0);
        assert_eq!(export_rows(&filtered, false).count(), 1);
        assert_eq!(export_rows(&filtered, true).count(), 0);
        let all = project_inventory(&state, &apps, &BTreeMap::new(), "", 0);
        let mut selected = export_rows(&all, true);
        assert_eq!(selected.next().unwrap().entry.stable_id, "chosen");
        assert!(selected.next().is_none());
    }
}
