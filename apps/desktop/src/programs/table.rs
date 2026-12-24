use super::*;
use crate::precision::Colors;

// Only the row paints its resting, hovered or inspected surface. A
// nested ZGX button otherwise layers its default hover/pressed fill over
// the cells (and not the checkbox or icon), especially with Windows tokens.
fn row_target(c: Colors) -> View {
    button()
        .p(0.)
        .border(0.)
        .bg(rgba(0))
        .hover(|s| s.bg(rgba(0)))
        .active(|s| s.bg(rgba(0)))
        .focus(move |s| s.outline(2., rgb(c.accent)).outline_offset(-2.))
}

fn row_surface(body: View, c: Colors, rest: u32, inspected: bool, checked: bool) -> View {
    let fill = if inspected {
        c.active
    } else if checked {
        c.selected
    } else {
        rest
    };
    let hovered = if inspected || checked { fill } else { c.hover };
    let body = body
        .relative()
        .bg(c.fill(fill))
        .hover(move |s| s.bg(c.fill(hovered)));
    if inspected {
        body.child(
            div()
                .absolute()
                .left(0.)
                .top(0.)
                .h_full()
                .w(space::UNIT)
                .bg(rgb(c.accent))
                .pointer_events(false)
                .accessible_hidden(),
        )
    } else {
        body
    }
}

pub(super) fn check(label: String, checked: bool, partial: bool) -> View {
    let c = colors();
    let active = checked || partial;
    let mut face = div()
        .size(19., 19.)
        .rounded(5.)
        .border(1.)
        .border_color(rgb(if active { c.accent } else { c.muted }))
        .bg(if active { rgb(c.accent) } else { rgba(0) })
        .items_center()
        .justify_center()
        .pointer_events(false);
    if checked {
        face = face.child(icon("check", c.on_accent(), 12.));
    } else if partial {
        face = face.child(div().w(8.).h(2.).bg(rgb(c.on_accent())));
    }
    row_target(c)
        .size(20., 36.)
        .shrink_0()
        .items_center()
        .justify_center()
        .rounded(4.)
        .role(Role::CheckBox)
        .accessible_label(label)
        .checked_when(move || checked)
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
    // The header has the same checkbox and tile reservation as the rows.
    // Split spare width by content instead of pouring it all into Name.
    let mut need = 2. * space::PANEL + 20. + 38. + 2. * space::GROUP + scaled_font(168.).max(168.);
    visible
        .iter()
        .copied()
        .map(|col| {
            let width = match col {
                Name => 168.,
                Size => 96.,
                Version | InstallationDate => 112.,
                AccountScope | Type => 88.,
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
        let weight = match self.col {
            InventoryColumn::Name => 2.,
            InventoryColumn::Version => 1.5,
            _ => 1.,
        };
        let cell = cell
            .flex_grow(weight)
            .flex_basis(self.width)
            .min_w(0.)
            .overflow_hidden();
        if self.col == InventoryColumn::Name {
            cell
        } else {
            cell.shrink_0()
                .when_container(Query::new().max_w(self.threshold), |s| s.hidden())
        }
    }
}
fn line() -> View {
    let c = colors();
    row()
        .w_full()
        .h_full()
        .min_w(0.)
        .items_center()
        .gap(space::GROUP)
        .px(space::PANEL)
        .border_edges(bottom_edge())
        .border_color(rgb(c.soft))
        .overflow_hidden()
}

fn new_badge(item: &InventoryRow, language: &str) -> View {
    let c = colors();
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
}

fn row_title(item: &InventoryRow, details: bool, language: &str) -> View {
    let c = colors();
    let mut name = row().items_center().min_w(0.).gap(space::RELATED).child(
        text(item.entry.display_name.clone())
            .min_w(0.)
            .truncate()
            .text_size(scaled_font(14.))
            .text_color(rgb(c.primary))
            .font_weight(500),
    );
    if item.is_new || item.is_update {
        name = name.child(
            new_badge(item, language)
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
            .text_size(scaled_font(13.))
            .text_color(rgb(c.secondary))
            .truncate(),
        );
    }
    row().min_w(0.).items_center().child(labels)
}
fn value(col: InventoryColumn, item: &InventoryRow, language: &str) -> View {
    let c = colors();
    if col == InventoryColumn::Name {
        return row_title(item, true, language);
    }
    let label = match col {
        InventoryColumn::AccountScope => {
            scope_label(&item.entry.account_scope, language).to_owned()
        }
        InventoryColumn::InstallationDate => {
            date_label(item.install_date.as_deref().unwrap_or_default())
        }
        _ => column_value(col, item),
    };
    let size = col == InventoryColumn::Size;
    row().items_center().child(
        text(value_or_dash(label))
            .min_w(0.)
            .text_size(scaled_font(13.))
            .font_weight(if size { 500 } else { 400 })
            .text_color(rgb(if size { c.primary } else { c.secondary }))
            .truncate(),
    )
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
            .hover(move |s| s.bg(c.fill(c.hover)))
            .child(
                text(label)
                    .min_w(0.)
                    .text_size(scaled_font(12.))
                    .text_color(rgb(c.secondary))
                    .font_weight(500)
                    .truncate(),
            );
        if col == state.sort_column {
            button = button.child(icon(
                if state.sort_direction == InventorySortDirection::Descending {
                    "arrow-down"
                } else {
                    "arrow-up"
                },
                c.secondary,
                12.,
            ));
        }
        self.change(spec.fit(button), true, move |s| {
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
            .h(scaled_font(46.).max(46.))
            .shrink_0()
            .bg(c.fill(c.panel))
            .child(master)
            .child(div().w(38.).shrink_0().accessible_hidden());
        if state.view_mode == InventoryViewMode::Details {
            for spec in specs {
                head = head.child(self.column_header(*spec, state));
            }
        } else {
            head = head.child(caption(self.t("Program", "Programm")).grow());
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
        self.change(
            check(label, item.selected, false).id(format!("program-check-{id}")),
            false,
            move |s| {
                s.toggle_selected(&id);
            },
        )
    }

    fn item_focus(&self, item: &InventoryRow, focused: bool) -> View {
        let c = colors();
        let ctx = self.clone();
        let id = item.entry.stable_id.clone();
        row_target(c)
            .id(format!("program-inspect-{id}"))
            .h_full()
            .grow()
            .flex_basis(0.)
            .min_w(0.)
            .rounded(6.)
            .overflow_hidden()
            .selected_when(move || focused)
            .accessible_label(format!(
                "{} · {}",
                item.entry.display_name,
                item.entry.publisher.as_deref().unwrap_or("")
            ))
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
                cells = cells.child(spec.fit(value(spec.col, item, &self.language)));
            }
        } else {
            cells = cells
                .child(row_title(item, false, &self.language).grow().flex_basis(0.))
                .child(
                    text(value_or_dash(
                        item.entry.version.clone().unwrap_or_default(),
                    ))
                    .text_size(scaled_font(13.))
                    .text_color(rgb(c.secondary))
                    .max_w(132.)
                    .truncate()
                    .when_container(Query::new().max_w(scaled_font(540.)), |s| s.hidden()),
                );
        }
        // The tile retains the per-row shortcut without a duplicate action
        // column. The remaining cells focus this record; only the checkbox
        // changes selection. These three targets must stay independent.
        let label = self.t("Leftovers", "Reste");
        let tile = row_target(c)
            .id(format!("program-leftovers-{}", item.entry.stable_id))
            .size(38., 38.)
            .shrink_0()
            .rounded(8.)
            .accessible_label(label)
            .child(self.program_icon(item, false));
        let tile = self.review(Some(&item.entry), label, tile).tooltip(format!(
            "{}: {}",
            self.t("Review leftovers", "Reste prüfen"),
            item.entry.display_name
        ));
        row_surface(
            line().child(self.item_check(item)).child(tile).child(cells),
            c,
            c.panel,
            focused,
            item.selected,
        )
    }

    fn icon_card(&self, item: &InventoryRow, focused: bool) -> View {
        let c = colors();
        let publisher = item.entry.publisher.clone().unwrap_or_default();
        let small = |label: String, ink: u32| {
            text(label)
                .text_size(scaled_font(12.))
                .text_color(rgb(ink))
                .min_w(0.)
                .truncate()
        };
        let (fill, edge) = match (item.selected, focused) {
            (true, _) => (c.accent_soft, c.accent),
            (false, true) => (c.elevated, c.strong),
            (false, false) => (c.surface, c.border),
        };
        let mut head = row()
            .w_full()
            .items_center()
            .gap(space::RELATED)
            .child(self.program_icon(item, false));
        if item.is_new || item.is_update {
            head = head.child(new_badge(item, &self.language));
        }
        let plain = !item.selected && !focused;
        // The card inspects, only the checkbox selects. They are siblings.
        div()
            .relative()
            .grow()
            .flex_basis(0.)
            .min_w(0.)
            .h_full()
            .rounded(12.)
            .border(1.)
            .border_color(rgb(edge))
            .bg(c.fill(fill))
            .overflow_hidden()
            .hover(move |s| if plain { s.bg(c.fill(c.hover)) } else { s })
            .child(
                self.item_focus(item, focused)
                    .w_full()
                    .rounded(12.)
                    .flex_col()
                    .items_start()
                    .justify_between()
                    .p(space::GROUP)
                    .child(head)
                    .child(
                        column()
                            .w_full()
                            .min_w(0.)
                            .gap(space::TIGHT)
                            .child(
                                text(item.entry.display_name.clone())
                                    .w_full()
                                    .truncate()
                                    .text_color(rgb(c.primary))
                                    .font_weight(600)
                                    .text_size(scaled_font(14.)),
                            )
                            .child(
                                row()
                                    .w_full()
                                    .items_center()
                                    .gap(space::RELATED)
                                    .child(
                                        small(value_or_dash(publisher), c.secondary)
                                            .grow()
                                            .flex_basis(0.),
                                    )
                                    .child(
                                        small(
                                            value_or_dash(format_size(item.entry.size_bytes)),
                                            c.primary,
                                        )
                                        .font_weight(500)
                                        .shrink_0(),
                                    ),
                            ),
                    ),
            )
            .child(self.item_check(item).absolute().top(4.).right(6.).w(32.))
    }

    pub(super) fn table(
        &self,
        projection: &Rc<InventoryProjection>,
        detail: Option<&InventoryRow>,
        state: &InventoryViewState,
        offset: Signal<f32>,
    ) -> View {
        let mode = state.view_mode;
        if mode != InventoryViewMode::Icons {
            return self.rows(projection, detail, state, offset, 1);
        }
        // As many cards in a row as fit, so a wide display shows more apps
        // instead of wider cards.
        let ctx = self.clone();
        let projection = projection.clone();
        let detail = detail.cloned();
        let state = state.clone();
        component(move |cx| {
            let size = cx.state(None::<Signal<(f32, f32)>>);
            let slot = size.clone();
            column()
                .w_full()
                .grow()
                .flex_basis(0.)
                .min_h(0.)
                .on_mount(move |node| {
                    slot.mutate(|size| {
                        *size = node.observe_size();
                        true
                    });
                })
                .child(switch(
                    move || {
                        let width = size
                            .with(|size| size.as_ref().map(Signal::get))
                            .map_or(0., |size| size.0);
                        card_columns(width)
                    },
                    move |columns, _| {
                        ctx.rows(
                            &projection,
                            detail.as_ref(),
                            &state,
                            offset.clone(),
                            columns,
                        )
                    },
                ))
        })
    }

    fn rows(
        &self,
        projection: &Rc<InventoryProjection>,
        detail: Option<&InventoryRow>,
        state: &InventoryViewState,
        offset: Signal<f32>,
        columns: usize,
    ) -> View {
        let mode = state.view_mode;
        let cards = mode == InventoryViewMode::Icons;
        let specs = layout(&state.visible_columns);
        let header = self.header(projection, state, &specs);
        let projection_owned = Rc::clone(projection);
        let items = visual_inventory_rows_in(projection, mode, columns);
        let count = items.len();
        let h = match mode {
            InventoryViewMode::Details => 64.,
            InventoryViewMode::List => 46.,
            InventoryViewMode::Icons => 138.,
        };
        // The one-point rule is part of the row pitch, not a layout gap.
        // The virtual list must use the identical pitch at every text scale.
        let height = scaled_font(h).max(h as f32).ceil();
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
                let entry_item = |row_index: usize| match &projection_owned.rows[row_index] {
                    InventoryListRow::Entry(item) => Some(item.as_ref()),
                    InventoryListRow::GroupHeader { .. } => None,
                };
                match &items[index] {
                    InventoryVisualRow::GroupHeader { name, count } => line()
                        .bg(c.fill(c.panel))
                        .child(caption(format!("{name} ({count})")).truncate()),
                    InventoryVisualRow::Entry(row_index) => {
                        let Some(item) = entry_item(*row_index) else {
                            return row();
                        };
                        ctx.item_line(item, focused(item), mode, &specs)
                    }
                    InventoryVisualRow::IconSet(indices) => {
                        let mut cards = indices
                            .iter()
                            .filter_map(|row_index| entry_item(*row_index))
                            .map(|r| ctx.icon_card(r, focused(r)))
                            .collect::<Vec<_>>();
                        // A short last row keeps the width of the others.
                        while cards.len() < columns {
                            cards.push(div().grow().flex_basis(0.));
                        }
                        row()
                            .w_full()
                            .h_full()
                            .gap(space::GROUP)
                            .px(space::PANEL)
                            .pb(space::GROUP)
                            .children_vec(cards)
                    }
                }
            },
        )
        .w_full()
        .min_h(0.)
        .grow()
        .flex_basis(0.)
        .keyboard_navigation(true)
        .scrollbar(true)
        .scrollbar_style(crate::precision::rail())
        .id("inventory-list");
        let mut table = column()
            .w_full()
            .container()
            .grow()
            .flex_basis(0.)
            .min_h(0.)
            .overflow_hidden();
        if !cards {
            table = table.child(header);
        }
        table.child(list)
    }
}

/// Cards stay between 210 and about 330 points wide.
fn card_columns(width: f32) -> usize {
    ((width - space::PANEL) / scaled_font(250.).max(222.))
        .floor()
        .clamp(1., 8.) as usize
}

#[cfg(test)]
mod tests {
    use super::*;
    use wcleaner_core::settings::{AccentColor, Theme};
    use zgx::input::{InputEvent, Key, PointerButton};
    use zgx::scene::Rect;
    use zgx::theme::tok;
    use zgx::widgets::Ui;

    #[test]
    fn programs_row_owns_the_fill_on_hover_press_and_keyboard_focus() {
        const W: usize = 320;
        const H: usize = 64;
        for (theme, accent) in [
            (Theme::Dark, AccentColor::Orange),
            (Theme::Dark, AccentColor::Teal),
            (Theme::Light, AccentColor::Violet),
            (Theme::HighContrast, AccentColor::Slate),
        ] {
            let c = crate::precision::palette(theme, accent);
            for (inspected, checked) in [(false, false), (false, true), (true, false), (true, true)]
            {
                let mut ui = Ui::new(W as f32, H as f32);
                // Simulate an unrelated toolkit accent, including hosts that
                // change their widget-state tokens underneath the app.
                let foreign = rgb(0x0264ff);
                ui.theme().set_system_tokens([
                    (tok::BUTTON_HOVER.0, foreign.into()),
                    (tok::BUTTON_PRESSED.0, foreign.into()),
                ]);
                let view = ui.mount(row_surface(
                    row()
                        .size(W as f32, H as f32)
                        .pl(space::PANEL)
                        .child(row_target(c).id("test-icon").size(48., 48.))
                        .child(row_target(c).id("test-body").w(224.).h_full()),
                    c,
                    c.sidebar,
                    inspected,
                    checked,
                ));
                let mut raster = zgx_desktop::raster::Raster::new(W, H);
                let fill = if inspected {
                    c.active
                } else if checked {
                    c.selected
                } else {
                    c.sidebar
                };
                let hover = if inspected || checked { fill } else { c.hover };
                let raster_frame = |ui: &mut Ui, raster: &mut zgx_desktop::raster::Raster, bg| {
                    ui.prepare_frame();
                    ui.scene.borrow_mut().flush();
                    raster.render(&ui.scene.borrow(), &[Rect::new(0., 0., W as f32, H as f32)]);
                    for x in [8, 24, 186, 300] {
                        assert_eq!(raster.pixels[28 * W + x], bg, "{theme:?} {accent:?}, x={x}");
                    }
                    assert_eq!(
                        raster.pixels[28 * W + 1],
                        if inspected { c.accent } else { bg }
                    );
                };
                raster_frame(&mut ui, &mut raster, fill);
                for (x, y) in [(24., 24.), (186., 24.)] {
                    ui.dispatch(InputEvent::PointerMove { x, y });
                    raster_frame(&mut ui, &mut raster, hover);
                    let button = PointerButton::Primary;
                    ui.dispatch(InputEvent::PointerDown { x, y, button });
                    raster_frame(&mut ui, &mut raster, hover);
                    ui.dispatch(InputEvent::PointerUp { x, y, button });
                    raster_frame(&mut ui, &mut raster, hover);
                }
                ui.dispatch(InputEvent::KeyDown {
                    key: Key::Tab,
                    repeat: false,
                    modifiers: Default::default(),
                });
                raster_frame(&mut ui, &mut raster, hover);
                let target = ui
                    .input
                    .focused()
                    .expect("keyboard focus must remain available");
                assert!(
                    view.find("test-icon") == Some(target)
                        || view.find("test-body") == Some(target)
                );
                let bounds = ui.scene.borrow().bounds(target);
                let x = (bounds.x + bounds.width * 0.5) as usize;
                let y = bounds.y as usize;
                assert!(
                    (y..y + 3).any(|y| raster.pixels[y * W + x] == c.accent),
                    "the focused control must retain a visible keyboard outline"
                );
            }
        }
    }
}
