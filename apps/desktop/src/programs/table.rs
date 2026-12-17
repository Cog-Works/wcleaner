use super::*;

fn check(label: String, checked: bool, partial: bool) -> View {
    let c = colors();
    let mark = if checked || partial {
        c.accent
    } else {
        c.secondary
    };
    let mut face = div()
        .size(14., 14.)
        .rounded(2.)
        .border(1.)
        .border_color(rgb(mark))
        .bg(rgb(if checked || partial {
            c.accent
        } else if c.canvas > 0xdddddd || c.contrast() {
            c.canvas
        } else {
            c.primary
        }))
        .items_center()
        .justify_center()
        .pointer_events(false);
    if checked {
        face = face.child(icon("check", c.on_accent(), 12.));
    } else if partial {
        face = face.child(div().w(8.).h(2.).bg(rgb(c.on_accent())));
    }
    button()
        .size(20., 28.)
        .p(0.)
        .shrink_0()
        .items_center()
        .justify_center()
        .rounded(4.)
        .role(Role::CheckBox)
        .accessible_label(label)
        .checked_when(move || checked)
        .bg(rgba(0))
        .border(0.)
        .focus(move |s| s.outline(2., rgb(c.accent)).outline_offset(-2.))
        .child(face)
}

// Header and rows use the same visibility thresholds. As the split view
// narrows, hide trailing metadata first. The inspector retains every field.
#[derive(Clone, Copy)]
struct CellSpec {
    col: InventoryColumn,
    width: f32,
    threshold: f32,
}
fn layout(visible: &[InventoryColumn]) -> Vec<CellSpec> {
    use InventoryColumn::*;
    let mut need = scaled_font(312.).max(312.);
    visible
        .iter()
        .copied()
        .map(|col| {
            let width = match col {
                Name => 0.,
                Size => 76.,
                Version => 92.,
                InstallationDate => 104.,
                AccountScope => 112.,
                Type => 80.,
                _ => 152.,
            };
            let width = scaled_font(width).max(width as f32);
            if col != Name {
                need += width + space::GROUP;
            }
            CellSpec {
                col,
                width,
                threshold: need,
            }
        })
        .collect()
}
impl CellSpec {
    fn fit(&self, cell: View) -> View {
        if self.col == InventoryColumn::Name {
            cell.grow().flex_basis(0.).min_w(0.).overflow_hidden()
        } else {
            cell.w(self.width)
                .shrink_0()
                .overflow_hidden()
                .when_container(Query::new().max_w(self.threshold), |s| s.hidden())
        }
    }
    fn align(&self, cell: View) -> View {
        if self.col == InventoryColumn::Size {
            cell.justify_end()
        } else {
            cell.justify_start()
        }
    }
}
fn action_slot(view: View) -> View {
    view.w(scaled_font(76.).max(76.))
        .shrink_0()
        .when_container(Query::new().max_w(scaled_font(380.)), |s| s.hidden())
}

fn line() -> View {
    let c = colors();
    row()
        .w_full()
        .h_full()
        .min_w(0.)
        .items_center()
        .gap(space::GROUP)
        .px(space::GROUP)
        .border_edges(bottom_edge())
        .border_color(rgb(c.border))
        .overflow_hidden()
}

fn row_title(item: &InventoryRow, details: bool, language: &str) -> View {
    let c = colors();
    let mut name = row().items_center().min_w(0.).gap(space::RELATED).child(
        text(item.entry.display_name.clone())
            .min_w(0.)
            .truncate()
            .text_size(scaled_font(13.))
            .text_color(rgb(c.primary))
            .font_weight(500),
    );
    if item.is_new || item.is_update {
        name = name.child(
            mono(
                tr(
                    language,
                    if item.is_new {
                        "programs.badge-new"
                    } else {
                        "programs.badge-update"
                    },
                )
                .to_uppercase(),
                9.,
                c.accent,
            )
            .rounded(4.)
            .px(space::TIGHT)
            .bg(rgb(c.accent_soft))
            .shrink_0()
            .when_container(Query::new().max_w(scaled_font(400.)), |s| s.hidden()),
        );
    }
    let mut labels = column()
        .min_w(0.)
        .grow()
        .flex_basis(0.)
        .gap(space::TIGHT)
        .child(name);
    if details {
        labels = labels.child(
            text(value_or_dash(
                item.entry.publisher.clone().unwrap_or_default(),
            ))
            .text_size(scaled_font(11.))
            .text_color(rgb(c.muted))
            .truncate(),
        );
    }
    row()
        .min_w(0.)
        .items_center()
        .gap(space::RELATED)
        .child(monogram(&item.entry.display_name, false))
        .child(labels)
}
fn value(col: InventoryColumn, item: &InventoryRow, language: &str) -> View {
    let c = colors();
    if col == InventoryColumn::Name {
        return row_title(item, true, language);
    }
    if col == InventoryColumn::AccountScope {
        return row().items_center().child(
            mono(
                scope_label(&item.entry.account_scope, language),
                10.,
                c.secondary,
            )
            .rounded(4.)
            .px(space::TIGHT)
            .border(1.)
            .border_color(rgb(c.strong))
            .bg(rgb(c.elevated))
            .truncate(),
        );
    }
    let value = if col == InventoryColumn::InstallationDate {
        date_label(item.install_date.as_deref().unwrap_or_default())
    } else {
        column_value(col, item)
    };
    let color = match col {
        InventoryColumn::Size => c.primary,
        InventoryColumn::InstallationDate => c.muted,
        _ => c.secondary,
    };
    row()
        .items_center()
        .child(mono(value_or_dash(value), 12., color).truncate())
}

impl Programs {
    fn column_header(&self, spec: CellSpec, state: &InventoryViewState) -> View {
        let c = colors();
        let col = spec.col;
        let label = match col {
            InventoryColumn::Name => self.t("Program", "Programm").to_owned(),
            InventoryColumn::InstallationDate => self.t("Installed", "Installiert").to_owned(),
            InventoryColumn::AccountScope => self.t("Scope", "Bereich").to_owned(),
            _ => column_label(col, &self.language),
        };
        let mut button = button()
            .bg(rgba(0))
            .border(0.)
            .p(0.)
            .h_full()
            .flex_row()
            .items_center()
            .gap(space::TIGHT)
            .accessible_label(label.clone())
            .focus(move |s| s.outline(2., rgb(c.accent)).outline_offset(-2.))
            .hover(move |s| s.bg(rgb(c.hover)))
            .child(caption(label).font_weight(600).truncate());
        if col == state.sort_column {
            button = button.child(icon(
                if state.sort_direction == InventorySortDirection::Descending {
                    "chevron-down"
                } else {
                    "chevron-up"
                },
                c.secondary,
                12.,
            ));
        }
        self.change(spec.fit(spec.align(button)), true, move |s| {
            if s.sort_column == col {
                s.sort_direction = match s.sort_direction {
                    InventorySortDirection::Ascending => InventorySortDirection::Descending,
                    InventorySortDirection::Descending => InventorySortDirection::Ascending,
                };
            } else {
                s.sort_column = col;
                s.sort_direction = InventorySortDirection::Ascending;
            }
        })
    }

    fn header(
        &self,
        projection: &InventoryProjection,
        state: &InventoryViewState,
        specs: &[CellSpec],
    ) -> View {
        let c = colors();
        let ids = visible_rows(projection)
            .map(|item| item.entry.stable_id.clone())
            .collect::<Vec<_>>();
        let n = ids
            .iter()
            .filter(|id| state.selected_ids.contains(*id))
            .count();
        let all = !ids.is_empty() && n == ids.len();
        let label = if all {
            self.t("Deselect visible", "Sichtbare abwählen").to_owned()
        } else {
            tr(&self.language, "programs.select-visible")
        };
        let master = self.change(check(label, all, n > 0 && !all), false, move |s| {
            if all {
                for id in &ids {
                    s.selected_ids.remove(id);
                }
            } else {
                s.select_ids(ids.iter().cloned());
            }
        });
        let mut head = line()
            .h(scaled_font(40.).max(40.))
            .shrink_0()
            .bg(rgb(c.elevated))
            .child(master);
        if state.view_mode == InventoryViewMode::Details {
            for spec in specs {
                head = head.child(self.column_header(*spec, state));
            }
        } else {
            head = head.child(caption(self.t("Program", "Programm")).grow());
        }
        if state.view_mode != InventoryViewMode::Icons {
            head = head.child(action_slot(
                row()
                    .justify_end()
                    .child(caption(self.t("Action", "Aktion")).font_weight(600)),
            ));
        }
        head
    }

    fn item_check(&self, item: &InventoryRow) -> View {
        let label = wcleaner_core::resources::trf(
            &self.language,
            if item.selected {
                "programs.deselect-entry"
            } else {
                "programs.select-entry"
            },
            &[&item.entry.display_name],
        );
        let id = item.entry.stable_id.clone();
        self.change(check(label, item.selected, false), false, move |s| {
            s.toggle_selected(&id);
        })
    }

    fn item_focus(&self, item: &InventoryRow, focused: bool) -> View {
        let c = colors();
        let ctx = self.clone();
        let id = item.entry.stable_id.clone();
        button()
            .p(0.)
            .h_full()
            .grow()
            .flex_basis(0.)
            .min_w(0.)
            .overflow_hidden()
            .bg(rgba(0))
            .border(0.)
            .selected_when(move || focused)
            .accessible_label(format!(
                "{} · {}",
                item.entry.display_name,
                item.entry.publisher.as_deref().unwrap_or("")
            ))
            .focus(move |s| s.outline(2., rgb(c.accent)).outline_offset(-2.))
            .on_click(move || ctx.focus(&id))
    }

    fn item_line(
        &self,
        item: &InventoryRow,
        focused: bool,
        mode: InventoryViewMode,
        specs: &[CellSpec],
    ) -> View {
        let c = colors();
        let mut cells = self
            .item_focus(item, focused)
            .flex_row()
            .items_center()
            .gap(space::GROUP);
        if mode == InventoryViewMode::Details {
            for spec in specs {
                cells = cells.child(spec.fit(spec.align(value(spec.col, item, &self.language))));
            }
        } else {
            cells = cells
                .child(row_title(item, false, &self.language).grow().flex_basis(0.))
                .child(
                    mono(
                        value_or_dash(item.entry.version.clone().unwrap_or_default()),
                        11.,
                        c.secondary,
                    )
                    .max_w(132.)
                    .truncate()
                    .when_container(Query::new().max_w(scaled_font(540.)), |s| s.hidden()),
                );
        }
        line()
            .bg(rgb(if focused { c.active } else { c.surface }))
            .hover(move |s| s.bg(rgb(if focused { c.active } else { c.hover })))
            .child(self.item_check(item))
            .child(cells)
            .child(action_slot(self.review(
                Some(&item.entry),
                self.t("Leftovers", "Reste"),
                false,
            )))
    }

    fn icon_card(&self, item: &InventoryRow, focused: bool) -> View {
        let c = colors();
        row()
            .items_center()
            .grow()
            .flex_basis(0.)
            .min_w(0.)
            .h_full()
            .gap(space::TIGHT)
            .px(space::RELATED)
            .bg(rgb(if focused { c.active } else { c.surface }))
            .border(1.)
            .border_color(rgb(c.border))
            .child(self.item_check(item))
            .child(
                self.item_focus(item, focused)
                    .flex_col()
                    .items_center()
                    .justify_center()
                    .gap(space::RELATED)
                    .child(monogram(&item.entry.display_name, true))
                    .child(
                        text(item.entry.display_name.clone())
                            .w_full()
                            .truncate()
                            .text_color(rgb(c.primary))
                            .text_size(scaled_font(12.)),
                    ),
            )
    }

    pub(super) fn table(
        &self,
        projection: &InventoryProjection,
        detail: Option<&InventoryRow>,
        state: &InventoryViewState,
        offset: Signal<f32>,
    ) -> View {
        let mode = state.view_mode;
        let specs = layout(&state.visible_columns);
        let header = self.header(projection, state, &specs);
        let items = visual_inventory_rows(projection, mode);
        let count = items.len();
        let h = match mode {
            InventoryViewMode::Details => 56.,
            InventoryViewMode::List => 40.,
            InventoryViewMode::Icons => 96.,
        };
        let height = (scaled_font(h).max(h as f32) / space::UNIT).ceil() * space::UNIT;
        let focused = detail.map(|r| r.entry.stable_id.clone());
        let ctx = self.clone();
        let c = colors();
        // Every mount has one immutable projection. Key by index into that
        // snapshot rather than cloning all rows again into a HashMap.
        let list = virtual_list(
            offset,
            height,
            4,
            move || count,
            |index| index,
            move |_, index, _| {
                let focused = |item: &InventoryRow| focused.as_ref() == Some(&item.entry.stable_id);
                match &items[index] {
                    InventoryVisualRow::GroupHeader { name, count } => line()
                        .bg(rgb(c.sidebar))
                        .child(caption(format!("{name} ({count})")).truncate()),
                    InventoryVisualRow::Entry(item) => {
                        ctx.item_line(item, focused(item), mode, &specs)
                    }
                    InventoryVisualRow::IconSet(rows) => row()
                        .w_full()
                        .h_full()
                        .children_vec(rows.iter().map(|r| ctx.icon_card(r, focused(r))).collect()),
                }
            },
        )
        .w_full()
        .min_h(0.)
        .grow()
        .flex_basis(0.)
        .keyboard_navigation(true)
        .scrollbar(true)
        .id("inventory-list");
        column()
            .w_full()
            .grow()
            .flex_basis(0.)
            .min_h(0.)
            .px(space::SECTION)
            .pt(space::GROUP)
            .pb(space::PANEL)
            .child(
                column()
                    .w_full()
                    .container()
                    .grow()
                    .flex_basis(0.)
                    .min_h(0.)
                    .max_h(count as f32 * height + scaled_font(40.).max(40.) + 2.)
                    .rounded(12.)
                    .border(1.)
                    .border_color(rgb(c.border))
                    .bg(rgb(c.surface))
                    .overflow_hidden()
                    .child(header)
                    .child(list),
            )
    }
}
