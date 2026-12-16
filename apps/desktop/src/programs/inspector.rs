use super::*;

fn uninstall_action(
    inventory_row: &InventoryRow,
    exec: Rc<DesktopExec>,
    armed_uninstall: Signal<Option<String>>,
    language: &str,
) -> View {
    let entry = inventory_row.entry.clone();
    let stable_id = format!(
        "vendor:{}",
        wcleaner_core::install_entry_identity_hash(&entry)
    );
    let armed_now =
        armed_uninstall.with_untracked(|armed| armed.as_deref() == Some(stable_id.as_str()));
    let armed_state = armed_uninstall.clone();
    let label = tr(
        language,
        if armed_now {
            "action.confirm-uninstall"
        } else {
            "action.uninstall"
        },
    );
    let c = colors();
    let disabled = exec.running.get()
        || entry
            .uninstall_command
            .as_deref()
            .is_none_or(|value| value.trim().is_empty());
    let title = entry.display_name.clone();
    let approve = action(label)
        .disabled(disabled)
        .text_color(rgb(c.danger))
        .border_color(rgb(if armed_now { c.danger } else { c.border }))
        .bg(rgb(if armed_now { c.danger_soft } else { c.surface }))
        .on_click(move || {
            if !is_current(&exec, &entry) || crate::fixture::current().is_some() {
                armed_state.set(None);
                return;
            }
            let row_id_click = stable_id.clone();
            let is_armed =
                armed_state.with_untracked(|armed| armed.as_deref() == Some(row_id_click.as_str()));
            // A second click delivered to the *old* button in the same
            // frame can only arm the confirmation, never execute it.
            if !armed_now {
                armed_state.set(Some(row_id_click));
                return;
            }
            if !is_armed {
                return;
            }
            armed_state.set(None);
            let entry_operation = entry.clone();
            // Keep the original scan roots even if the vendor removes its
            // inventory registration.
            let review_entry = entry_operation.clone();
            let review_armed = armed_state.clone();
            spawn_desktop_operation(
                &exec,
                format!(
                    "Running vendor uninstaller for {}...",
                    entry_operation.display_name
                ),
                move || execute_vendor_uninstall_entry(&entry_operation),
                move |exec| {
                    exec.running.set(false);
                    if !exec.review.is_open() {
                        exec.open_review(review_entry, &review_armed);
                    }
                },
            );
        });
    if !armed_now {
        return approve;
    }
    let message = phrase(
        language,
        "Start the vendor uninstaller for",
        "Deinstallation starten für",
    );
    column()
        .w_full()
        .gap(space::RELATED)
        .p(space::GROUP)
        .bg(rgb(c.danger_soft))
        .rounded(8.)
        .child(
            text(format!("{message} {title}?"))
                .text_color(rgb(c.primary))
                .text_size(scaled_font(12.))
                .text_wrap(true),
        )
        .child(
            row()
                .w_full()
                .flex_wrap()
                .gap(space::RELATED)
                .child(
                    action(phrase(language, "Cancel", "Abbrechen")).on_click(move || {
                        armed_uninstall.set(None);
                    }),
                )
                .child(approve),
        )
}

fn metric(heading: &str, value: String) -> View {
    let c = colors();
    column()
        .min_w(0.)
        .grow()
        .flex_basis(0.)
        .p(space::RELATED)
        .gap(space::TIGHT)
        .border(1.)
        .border_color(rgb(c.border))
        .rounded(8.)
        .min_h(76.)
        .child(caption(heading).text_wrap(true))
        .child(
            mono(value, 14., c.primary)
                .font_weight(600)
                .w_full()
                .text_wrap(true),
        )
}

fn ownership_note(item: &InventoryRow, lang: &str) -> View {
    let c = colors();
    let e = &item.entry;
    let evidence = if e.kind == wcleaner_core::InstallKind::Msi && e.product_id.is_some() {
        phrase(lang, "MSI product ID recorded", "MSI-Produkt-ID erfasst")
    } else if e.registry_key.is_some() {
        phrase(
            lang,
            "Uninstall registry entry",
            "Deinstallationseintrag in der Registry",
        )
    } else {
        phrase(
            lang,
            "Limited registration details",
            "Wenige Registrierungsdaten",
        )
    };
    let message = format!(
        "{evidence} · {}",
        phrase(lang, "review each match", "Treffer einzeln prüfen")
    );
    column()
        .w_full()
        .gap(space::TIGHT)
        .child(caption(phrase(
            lang,
            "Ownership evidence",
            "Zuordnungsmerkmale",
        )))
        .child(
            row()
                .w_full()
                .p(space::GROUP)
                .gap(space::RELATED)
                .items_center()
                .rounded(8.)
                .border(1.)
                .border_color(rgb(c.border))
                .bg(rgb(c.surface))
                .child(icon("shield-check", c.safe, 16.))
                .child(
                    text(message)
                        .min_w(0.)
                        .grow()
                        .flex_basis(0.)
                        .text_size(scaled_font(12.))
                        .text_wrap(true)
                        .text_color(rgb(c.secondary)),
                ),
        )
}

impl Programs {
    fn hero_panel(&self, item: &InventoryRow, total: u64) -> View {
        let e = &item.entry;
        let c = colors();
        let ink = program_color(&e.display_name);
        let share = e
            .size_bytes
            .filter(|_| total > 0)
            .map(|bytes| (100. * bytes as f64 / total as f64).clamp(0., 100.));
        let scope = scope_label(&e.account_scope, &self.language);
        let scope = match &e.registry_view {
            Some(wcleaner_core::RegistryView::X64) => format!("{scope} · Win64"),
            Some(wcleaner_core::RegistryView::X86) => format!("{scope} · Win32"),
            None => scope.to_owned(),
        };
        let disk = share.map_or_else(
            || "—".to_owned(),
            |percent| format!("{percent:.0}% {}", self.t("of indexed apps", "der Apps")),
        );
        let head = row()
            .items_center()
            .w_full()
            .gap(space::GROUP)
            .child(monogram(&e.display_name, true))
            .child(
                column()
                    .min_w(0.)
                    .grow()
                    .flex_basis(0.)
                    .gap(space::TIGHT)
                    .child(
                        text(e.display_name.clone())
                            .text_size(scaled_font(14.))
                            .font_weight(600)
                            .text_color(rgb(c.primary))
                            .text_wrap(true),
                    )
                    .child(
                        text(value_or_dash(e.publisher.clone().unwrap_or_default()))
                            .text_size(scaled_font(12.))
                            .text_color(rgb(c.muted))
                            .text_wrap(true),
                    ),
            );
        let bar = column()
            .w_full()
            .gap(space::TIGHT)
            .child(
                row()
                    .w_full()
                    .gap(space::TIGHT)
                    .flex_wrap()
                    .justify_between()
                    .child(mono(self.t("DISK SHARE", "ANTEIL"), 10., c.muted))
                    .child(mono(disk, 10., c.muted)),
            )
            .child(
                div()
                    .w_full()
                    .h(8.)
                    .rounded(4.)
                    .border(1.)
                    .border_color(rgb(c.border))
                    .bg(rgb(c.canvas))
                    .overflow_hidden()
                    .child(
                        div()
                            .h_full()
                            .w_percent(share.unwrap_or(0.) as f32)
                            .rounded(4.)
                            .bg(rgb(ink))
                            .relative()
                            .child(crate::precision::dither(c.primary)),
                    ),
            );
        let footprint = metric(
            self.t("Footprint", "Größe"),
            value_or_dash(format_size(e.size_bytes)),
        );
        let account = metric(self.t("Account scope", "Kontobereich"), scope);
        let stats = if scaled_font(12.) > 14. {
            column()
                .w_full()
                .gap(space::RELATED)
                .child(footprint.flex_basis(zgx::layout::Length::Auto))
                .child(account.flex_basis(zgx::layout::Length::Auto))
        } else {
            row()
                .w_full()
                .gap(space::RELATED)
                .child(footprint)
                .child(account)
        };
        let label = self.t("Review Leftovers", "Reste prüfen");
        column()
            .relative()
            .w_full()
            .shrink_0()
            .p(space::PANEL)
            .pt(space::PAGE + space::TIGHT)
            .gap(space::GROUP)
            .border_edges(bottom_edge())
            .border_color(rgb(c.border))
            .overflow_hidden()
            .child(hero(ink))
            .child(head)
            .child(bar.my(space::TIGHT))
            .child(stats)
            .child(self.review(Some(e), label, true).w_full())
    }

    fn note_editor(&self, item: &InventoryRow, comment: Signal<String>) -> View {
        let c = colors();
        let state = self.state.clone();
        let status = self.status.clone();
        let id = item.entry.stable_id.clone();
        let mut body = column()
            .gap(space::RELATED)
            .w_full()
            .child(caption(self.t("Local note", "Lokale Notiz")));
        if !item.comment.is_empty() {
            body = body.child(
                text(item.comment.clone())
                    .w_full()
                    .p(space::RELATED)
                    .rounded(8.)
                    .text_wrap(true)
                    .bg(rgb(c.surface))
                    .border(1.)
                    .border_color(rgb(c.border))
                    .text_size(scaled_font(12.))
                    .text_color(rgb(c.secondary)),
            );
        }
        let editor = text_input(
            self.t("Add or replace note", "Notiz bearbeiten"),
            comment.clone(),
        )
        .w_full()
        .bg(rgb(c.canvas))
        .text_size(scaled_font(12.))
        .rounded(6.)
        .border(1.)
        .border_color(rgb(c.border))
        .p(space::RELATED)
        .text_color(rgb(c.primary))
        .placeholder(self.t("Add or replace note", "Notiz bearbeiten"))
        .placeholder_color(rgb(c.muted));
        let save = action(tr(&self.language, "programs.set-comment")).on_click(move || {
            let value = comment.with_untracked(Clone::clone);
            if try_mutate_view_state(&state, &status, |s| s.set_comment(&id, &value).map(|_| ())) {
                comment.set(String::new());
            }
        });
        body.child(editor).child(row().child(save))
    }

    pub(super) fn inspector(
        &self,
        item: &InventoryRow,
        total: u64,
        comment: Signal<String>,
        projection: &InventoryProjection,
    ) -> View {
        let c = colors();
        let lang = &self.language;
        let e = &item.entry;
        let mut info = column()
            .w_full()
            .p(space::PANEL)
            .gap(space::SECTION)
            .child(ownership_note(item, lang))
            .child(field(
                self.t("Install location", "Installationsort"),
                e.install_location.as_deref().unwrap_or_default(),
            ))
            .child(field(
                self.t("Registry key", "Registrierungsschlüssel"),
                e.registry_key.as_deref().unwrap_or_default(),
            ))
            .child(field(
                self.t("Vendor uninstall command", "Deinstallationsbefehl"),
                e.uninstall_command.as_deref().unwrap_or_default(),
            ));
        // A selection is a review queue, not consent to run the next uninstaller.
        let queue = visible_rows(projection)
            .filter(|r| r.selected)
            .collect::<Vec<_>>();
        if queue.len() > 1 {
            let selected = queue.iter().position(|r| r.entry.stable_id == e.stable_id);
            let next = queue[selected.map_or(0, |i| (i + 1) % queue.len())]
                .entry
                .stable_id
                .clone();
            let ctx = self.clone();
            info = info.child(
                action(format!(
                    "{} ({})",
                    self.t("Next selected", "Nächste Auswahl"),
                    queue.len()
                ))
                .on_click(move || ctx.focus(&next)),
            );
        }
        let mut actions = row().w_full().gap(space::RELATED).flex_wrap();
        if let Some(exec) = self.exec.clone() {
            let status = self.status.clone();
            let entry = e.clone();
            actions = actions
                .child(
                    action(tr(lang, "programs.catalog"))
                        .disabled(exec.running.get())
                        .on_click(move || {
                            crate::fixture::live(|| status.set(match_catalog_entry(&entry)));
                        }),
                )
                .child(uninstall_action(item, exec, self.armed.clone(), lang));
        }
        info = info.child(self.note_editor(item, comment)).child(actions);
        let installed = item.install_date.as_deref().map(date_label);
        for (label, value) in [
            ("programs.version", e.version.as_deref()),
            ("programs.install-date", installed.as_deref()),
            ("programs.product", e.product_id.as_deref()),
            ("programs.website", item.website.as_deref()),
            ("programs.help-link", item.help_link.as_deref()),
            ("programs.update-link", item.update_link.as_deref()),
        ] {
            if let Some(value) = value.filter(|v| !v.is_empty()) {
                info = info.child(field(&tr(lang, label), value));
            }
        }
        let mut flags = vec![format!("{:?}", e.kind)];
        if e.system_component {
            flags.push(self.t("System", "System").into());
        }
        if e.hidden {
            flags.push(self.t("Hidden", "Versteckt").into());
        }
        info = info.child(field(&tr(lang, "column.type"), flags.join(" · ")));
        scroll(self.inspector_scroll.clone())
            .id("program-inspector")
            .scrollbar(true)
            .w(320.)
            .shrink_0()
            .h_full()
            .min_h(0.)
            .min_w(0.)
            .bg(rgb(c.sidebar))
            .border_edges(Insets {
                left: 1.,
                ..Default::default()
            })
            .border_color(rgb(c.border))
            .when_container(Query::new().max_w(1052.), |s| s.w(264.))
            .when_container(narrow(), |s| {
                s.w_full().h_percent(38.).border_edges(Insets {
                    top: 1.,
                    ..Default::default()
                })
            })
            .child(
                column()
                    .w_full()
                    .min_w(0.)
                    .child(self.hero_panel(item, total))
                    .child(info),
            )
    }
}
