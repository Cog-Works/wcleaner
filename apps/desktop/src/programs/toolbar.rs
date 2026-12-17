use super::*;

fn popup(title: &str, anchor: View, body: View, size: f32) -> View {
    let title = title.to_owned();
    let c = colors();
    component(move |cx| {
        let opened = cx.state(false);
        let toggle = opened.clone();
        popover(
            title,
            opened,
            anchor.on_click(move || {
                toggle.update(|v| *v = !*v);
            }),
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
                .child(body),
        )
    })
}

fn pill(label: impl Into<String>, active: bool, segmented: bool) -> View {
    let label = label.into();
    let c = colors();
    let (fg, bg, edge) = match (active, segmented) {
        (true, true) => (c.primary, c.elevated, c.elevated),
        (true, false) => (c.accent, c.accent_soft, c.accent),
        (false, _) => (c.secondary, c.surface, c.border),
    };
    control(&label, false)
        .px(space::RELATED)
        .py(0.)
        .rounded(if segmented { 4. } else { 6. })
        .min_h(scaled_font(if segmented { 24. } else { 28. }).max(24.))
        .selected_when(move || active)
        .bg(rgb(bg))
        .border(if segmented { 0. } else { 1. })
        .border_color(rgb(edge))
        .hover(move |s| s.bg(rgb(c.hover)))
        .child(
            text(label)
                .text_color(rgb(fg))
                .text_size(scaled_font(if segmented { 11. } else { 12. })),
        )
}

impl Programs {
    pub(super) fn toolbar(
        &self,
        projection: &Rc<InventoryProjection>,
        detail: Option<&InventoryRow>,
        state: &InventoryViewState,
        group_input: Signal<String>,
        delta: InventoryMergeSummary,
        total: u64,
    ) -> View {
        let c = colors();
        let lang = &self.language;
        let count = state.selected_ids.len();
        let n = projection.visible_entries;
        let footprint = if total > 0 {
            format_size(Some(total))
        } else {
            "—".to_owned()
        };
        let subtitle = format!(
            "{} · {n} {} · {footprint} {}",
            self.t("Virtualized inventory", "Inventar"),
            self.t("apps", "Apps"),
            self.t("total footprint", "indiziert")
        );
        let mut controls = row()
            .gap(space::RELATED)
            .items_center()
            .flex_wrap()
            .min_w(0.);
        if count > 0 {
            let title = format!(
                "{count} {}",
                self.t("selected · Clear", "· Auswahl aufheben")
            );
            let compact = scaled_font(400.);
            let clear = control(&title, false)
                .child(
                    text(title)
                        .text_size(scaled_font(12.))
                        .when_container(Query::new().max_w(compact), |s| s.hidden()),
                )
                .child(
                    text(format!("{count} ×"))
                        .text_size(scaled_font(12.))
                        .when_container(Query::new().min_w(compact + 1.), |s| s.hidden()),
                );
            controls = controls.child(self.change(clear, false, |s| {
                s.clear_selection();
            }));
        }
        let export = self.t("Export", "Export");
        let anchor = control(export, false)
            .child(icon("download", c.primary, 14.))
            .child(
                text(export)
                    .text_size(scaled_font(12.))
                    .when_container(Query::new().max_w(scaled_font(640.)), |s| s.hidden()),
            );
        controls = controls.child(if let Some(exec) = self.exec.clone() {
            let columns = exec
                .export_visible_columns
                .get()
                .then(|| state.visible_columns.clone());
            let snapshot = projection.clone();
            let language = self.language.clone();
            // A closed popup shouldn't deep-clone thousands of rows on every
            // keystroke. Capture the exact projection the user inspected and
            // materialize the export snapshot when the portal first opens.
            let buttons = component(move |_| {
                let snap = crate::list_export::Snapshot::Programs(
                    visible_rows(&snapshot).cloned().collect(),
                    columns,
                );
                crate::list_export::controls(exec, snap, &language)
            });
            let body = column()
                .w_full()
                .p(space::PANEL)
                .gap(space::GROUP)
                .child(caption(tr(lang, "export.programs")))
                .child(buttons);
            popup(export, anchor.disabled(n == 0), body, 352.)
        } else {
            anchor.disabled(true)
        });
        let review_label = self.t("Review Leftovers (F2)", "Reste prüfen (F2)");
        controls = controls.child(
            self.review(detail.map(|r| &r.entry), review_label, true)
                .shortcut("F2"),
        );
        let title = row()
            .w_full()
            .items_center()
            .flex_wrap()
            .gap(space::RELATED)
            .child(
                column()
                    .grow()
                    .flex_basis(0.)
                    .min_w(scaled_font(160.))
                    .gap(space::TIGHT)
                    .child(
                        text(self.t("Installed Programs", "Installierte Programme"))
                            .text_size(scaled_font(16.))
                            .font_weight(600)
                            .text_color(rgb(c.primary))
                            .truncate(),
                    )
                    .child(
                        text(subtitle)
                            .when_container(Query::new().max_w(scaled_font(380.)), |s| s.hidden())
                            .text_size(scaled_font(12.))
                            .text_color(rgb(c.muted))
                            .truncate(),
                    ),
            )
            .child(controls);
        let filters = row()
            .items_center()
            .gap(space::RELATED)
            .flex_wrap()
            .child(self.change(
                pill(
                    self.t("All", "Alle"),
                    !(state.include_system
                        || state.include_hidden
                        || state.new_only
                        || state.updates_only),
                    false,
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
                pill(self.t("New", "Neu"), state.new_only, false),
                true,
                |s| s.new_only = !s.new_only,
            ))
            .child(
                self.change(pill("Updates", state.updates_only, false), true, |s| {
                    s.updates_only = !s.updates_only
                }),
            )
            .child(
                self.change(
                    pill("System", state.include_system, false)
                        .accessible_label(tr(lang, "programs.show-system")),
                    true,
                    |s| s.include_system = !s.include_system,
                ),
            )
            .child(self.options(state, group_input, delta));
        let mut modes = row()
            .items_center()
            .bg(rgb(c.surface))
            .border(1.)
            .border_color(rgb(c.border))
            .rounded(6.)
            .p(space::TIGHT)
            .flex_wrap();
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
        column()
            .w_full()
            .shrink_0()
            .gap(space::RELATED)
            .px(space::SECTION)
            .pt(space::PANEL)
            .pb(space::GROUP)
            .bg(rgb(c.canvas))
            .border_edges(bottom_edge())
            .border_color(rgb(c.border))
            .child(title)
            .child(
                row()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .flex_wrap()
                    .gap(space::RELATED)
                    .child(filters)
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
        let anchor = control(title, false)
            .min_h(scaled_font(28.).max(28.))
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
