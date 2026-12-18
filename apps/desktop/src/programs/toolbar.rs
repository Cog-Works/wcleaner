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

fn segmented_group() -> View {
    let c = colors();
    row()
        .items_center()
        .flex_wrap()
        .bg(rgb(c.sidebar))
        .gap(space::TIGHT)
        .border(1.)
        .border_color(rgb(c.border))
        .rounded(9.)
        .p(space::TIGHT)
}

fn pill(label: impl Into<String>, active: bool, segmented: bool) -> View {
    let label = label.into();
    let c = colors();
    let (fg, bg, edge) = match (active, segmented) {
        (true, true) => (c.primary, c.selected, c.selected),
        (true, false) => (c.accent, c.accent_soft, c.accent),
        (false, true) => (c.secondary, c.sidebar, c.border),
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
        .bg(rgb(bg))
        .border(if segmented { 0. } else { 1. })
        .border_color(rgb(edge))
        .hover(move |s| s.bg(rgb(if active { bg } else { c.hover })))
        .active(move |s| s.bg(rgb(if active { bg } else { c.selected })))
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
    pub(super) fn page_header(
        &self,
        projection: &Rc<InventoryProjection>,
        detail: Option<&InventoryRow>,
        state: &InventoryViewState,
        total: u64,
        measured: usize,
    ) -> View {
        let c = colors();
        let lang = &self.language;
        let n = projection.visible_entries;
        let footprint = if measured > 0 {
            format_size(Some(total))
        } else {
            "—".to_owned()
        };
        let noun = if n == 1 {
            self.t("program", "Programm")
        } else {
            self.t("programs", "Programme")
        };
        let subtitle = format!(
            "{n} {noun}   ·   {footprint} {}",
            if measured == n {
                self.t("total footprint", "Gesamtgröße")
            } else {
                self.t("known footprint", "bekannte Größe")
            }
        );
        let export = self.t("Export", "Export");
        let anchor = control(export, false)
            .px(space::PANEL)
            .min_h(scaled_font(38.).max(38.))
            .child(icon("download", c.primary, 17.))
            .child(
                text(export)
                    .text_size(scaled_font(14.))
                    .font_weight(600)
                    .when_container(Query::new().max_w(scaled_font(620.)), |s| s.hidden()),
            );
        let selected_only = !state.selected_ids.is_empty();
        let export_control = if let Some(exec) = self.exec.clone() {
            let columns = exec
                .export_visible_columns
                .get()
                .then(|| state.visible_columns.clone());
            let snapshot = projection.clone();
            let language = self.language.clone();
            let visible = if selected_only {
                export_rows(projection, true).count()
            } else {
                n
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
        } else {
            anchor.disabled(true)
        };
        let review_label = self.t("Review Leftovers (F2)", "Reste prüfen (F2)");
        let review = control(review_label, true)
            .px(space::PANEL)
            .child(icon("scan-search", c.on_accent(), 17.))
            .child(
                text(self.t("Review leftovers   F2", "Reste prüfen   F2"))
                    .font_weight(600)
                    .text_size(scaled_font(14.))
                    .text_color(rgb(c.on_accent()))
                    .when_container(Query::new().max_w(scaled_font(504.)), |s| s.hidden()),
            );
        let controls = row()
            .gap(space::GROUP)
            .items_center()
            .min_w(0.)
            .child(export_control)
            .child(
                self.review(detail.map(|r| r.entry.as_ref()), review_label, review)
                    .shortcut("F2")
                    .tooltip(review_label),
            );
        row()
            .w_full()
            .min_h(scaled_font(66.))
            .shrink_0()
            .items_center()
            .flex_wrap()
            .gap(space::GROUP)
            .child(
                column()
                    .grow()
                    .flex_basis(0.)
                    .min_w(scaled_font(180.))
                    .gap(space::TIGHT)
                    .child(crate::motion::route_label(
                        heading(self.t("Installed Programs", "Installierte Programme"), 32.)
                            .heading(1)
                            .line_height(scaled_font(42.))
                            .when_container(Query::new().max_w(scaled_font(592.)), |s| {
                                s.text_size(scaled_font(22.)).line_height(scaled_font(30.))
                            })
                            .text_wrap(true)
                            .w_full(),
                    ))
                    .child(
                        text(subtitle)
                            .text_size(scaled_font(14.))
                            .text_color(rgb(c.secondary))
                            .text_wrap(true),
                    ),
            )
            .child(controls)
    }

    pub(super) fn toolbar(
        &self,
        state: &InventoryViewState,
        group_input: Signal<String>,
        delta: InventoryMergeSummary,
    ) -> View {
        let lang = &self.language;
        let filters = segmented_group()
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
        let mut modes = segmented_group();
        for mode in [
            InventoryViewMode::Details,
            InventoryViewMode::List,
            InventoryViewMode::Icons,
        ] {
            modes = modes.child(self.change(
                pill(mode_name(mode, lang), state.view_mode == mode, true),
                true,
                move |s| s.view_mode = mode,
            ));
        }
        row()
            .w_full()
            .min_h(scaled_font(40.))
            .shrink_0()
            .items_center()
            .justify_between()
            .flex_wrap()
            .gap(space::RELATED)
            .child(filters)
            .child(
                row()
                    .items_center()
                    .flex_wrap()
                    .gap(space::TIGHT)
                    .child(crate::precision_modules::refresh_control(
                        &self.exec, lang, "",
                    ))
                    .child(self.options(state, group_input, delta))
                    .child(modes),
            )
    }

    pub(super) fn selection_actions(
        &self,
        projection: &InventoryProjection,
        state: &InventoryViewState,
        detail: Option<&InventoryRow>,
    ) -> View {
        let c = colors();
        let count = state.selected_ids.len();
        let tray = row()
            .w_full()
            .shrink_0()
            .min_h(scaled_font(52.).max(52.))
            .items_center()
            .gap(space::RELATED)
            .rounded(10.);
        if count == 0 {
            return tray.px(space::TIGHT).child(
                text(self.t(
                    "Select programs to export a custom list.",
                    "Programme für eine eigene Exportliste auswählen.",
                ))
                .text_size(scaled_font(13.))
                .text_color(rgb(c.muted))
                .text_wrap(true),
            );
        }
        // Navigate the visible checked items, never dispatch or pre-authorize
        // an uninstall. Avoid retaining full entry copies for a large queue.
        let mut first = None;
        let mut next = None;
        let mut take_next = false;
        let mut visible = 0;
        for selected in export_rows(projection, true) {
            let id = &selected.entry.stable_id;
            first.get_or_insert(id);
            if take_next {
                next = Some(id);
            }
            take_next = detail.is_some_and(|d| d.entry.stable_id == *id);
            visible += 1;
        }
        let title = match count {
            1 => self
                .t("1 program selected", "1 Programm ausgewählt")
                .to_owned(),
            _ => format!(
                "{count} {}",
                self.t("programs selected", "Programme ausgewählt")
            ),
        };
        let title = if count > visible {
            format!("{title} · {visible} {}", self.t("visible", "sichtbar"))
        } else {
            title
        };
        let mut tray = tray
            .px(space::PANEL)
            .py(space::TIGHT)
            .flex_wrap()
            .bg(rgb(c.surface))
            .child(
                text(title)
                    .min_w(scaled_font(94.))
                    .grow()
                    .flex_basis(0.)
                    .text_wrap(true)
                    .font_weight(600)
                    .text_size(scaled_font(13.))
                    .text_color(rgb(c.primary)),
            );
        if let Some(next) = next.or(first).filter(|_| visible > 1) {
            let ctx = self.clone();
            let next = next.clone();
            let title = format!("{} ({visible})", self.t("Next selected", "Nächste Auswahl"));
            tray = tray.child(
                control(&title, false)
                    .min_h(scaled_font(32.).max(32.))
                    .px(space::RELATED)
                    .bg(rgba(0))
                    .border(0.)
                    .child(icon("chevron-right", c.secondary, 16.))
                    .on_click(move || ctx.focus(&next))
                    .tooltip(title),
            );
        }
        let clear = control(
            format!(
                "{count} {}",
                self.t("selected · Clear", "· Auswahl aufheben")
            ),
            false,
        )
        .min_h(scaled_font(32.).max(32.))
        .px(0.)
        .bg(rgba(0))
        .border(0.)
        .child(
            text(self.t("Clear selection", "Auswahl löschen"))
                .font_weight(500)
                .text_size(scaled_font(13.))
                .text_color(rgb(c.accent)),
        );
        tray.child(self.change(clear, false, |s| {
            s.clear_selection();
        }))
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
        let anchor = control(title, false)
            .min_h(scaled_font(36.).max(36.))
            .bg(rgba(0))
            .border(0.)
            .px(space::RELATED)
            .child(icon(
                "sliders-horizontal",
                if state.include_hidden {
                    c.accent
                } else {
                    c.secondary
                },
                14.,
            ));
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
