use super::*;

/// Opens the same review as a longer list. It never starts an uninstaller.
fn uninstall_action(inventory_row: &InventoryRow, exec: Rc<DesktopExec>, language: &str) -> View {
    let c = colors();
    let entry = inventory_row.entry.clone();
    let label = tr(language, "action.uninstall");
    let query = exec.cleanup.query.clone();
    let busy = exec.running.clone();
    let lang = language.to_owned();
    control(&label, false)
        .id("program-uninstall")
        .max_w_percent(100.)
        .child(icon("trash-2", c.danger, 16.))
        .child(
            text(label)
                .min_w(0.)
                .text_wrap(true)
                .text_size(scaled_font(14.))
                .font_weight(600),
        )
        .text_color(rgb(c.danger))
        .disabled(!has_vendor_command(&entry))
        .disabled_when(move || busy.get())
        .on_click(move || {
            if is_current(&exec, &entry) {
                bulk::open(&exec, &query, &lang, vec![(*entry).clone()]);
            }
        })
}

// The ring only depicts the known sizes in the *visible* projection. It
// never claims that this space can be recovered by an uninstall.
fn disk_share(size: Option<u64>, total: u64) -> Option<f64> {
    size.filter(|_| total != 0)
        .map(|bytes| (bytes as f64 / total as f64).min(1.))
}

fn footprint_ring(share: Option<f64>, description: &str) -> View {
    let c = colors();
    let percent = share.map_or_else(|| "—".to_owned(), |f| format!("{:.0}%", 100. * f));
    // All geometry and colors are local numeric values, never app-supplied
    // SVG, shell icons or URLs. Keep the label selectable by screen readers.
    let track = if c.contrast() { c.secondary } else { c.strong };
    let ring = share.filter(|share| *share > 0.).map_or_else(String::new, |fraction| {
        let circumference = 2. * std::f64::consts::PI * 38.5;
        let arc = fraction * circumference;
        format!(
            r##"<circle cx="43" cy="43" r="38.5" stroke="#{:06x}" stroke-dasharray="{arc:.3} {circumference:.3}" transform="rotate(-90 43 43)"/>"##, c.accent
        )
    });
    let xml = format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 86 86" fill="none" stroke-width="7"><circle cx="43" cy="43" r="38.5" stroke="#{track:06x}"/>{ring}</svg>"##
    );
    let glyph = SvgData::new(xml.into_bytes()).expect("built-in footprint chart");
    let side = scaled_font(64.).max(86.);
    row()
        .size(side, side)
        .shrink_0()
        .relative()
        .items_center()
        .justify_center()
        .child(
            svg("", std::sync::Arc::new(glyph))
                .absolute()
                .left(0.)
                .top(0.)
                .size(side, side)
                .accessible_hidden()
                .pointer_events(false),
        )
        .child(heading(&percent, 17.).accessible_label(format!("{description}: {percent}")))
        .tooltip(format!("{description}: {percent}"))
}

fn ownership_note(item: &InventoryRow, lang: &str) -> View {
    let c = colors();
    let e = &item.entry;
    // Registration is evidence to review, not a signature verification.
    let (evidence, known) = if e.kind == wcleaner_core::InstallKind::Msi
        && e.product_id
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
    {
        (
            phrase(lang, "MSI product ID recorded", "MSI-Produkt-ID erfasst"),
            true,
        )
    } else if e
        .registry_key
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
    {
        (
            phrase(
                lang,
                "Uninstall registry entry",
                "Deinstallationseintrag in der Registry",
            ),
            true,
        )
    } else {
        (
            phrase(
                lang,
                "Limited registration details",
                "Wenige Registrierungsdaten",
            ),
            false,
        )
    };
    let message = format!(
        "{evidence} · {}",
        phrase(lang, "review each match", "Treffer einzeln prüfen")
    );
    column()
        .w_full()
        .gap(space::RELATED)
        .child(caption(phrase(lang, "Ownership evidence", "Zuordnungsmerkmale")).text_wrap(true))
        .child(
            row()
                .w_full()
                .gap(space::RELATED)
                .items_center()
                .child(if known {
                    icon("shield-check", c.safe, 17.)
                } else {
                    icon("shield-alert", c.caution, 17.)
                })
                .child(
                    text(message)
                        .min_w(0.)
                        .grow()
                        .flex_basis(0.)
                        .text_size(scaled_font(13.))
                        .line_height(scaled_font(20.))
                        .text_wrap(true)
                        .text_color(rgb(c.secondary)),
                ),
        )
}

impl Programs {
    fn hero_panel(&self, item: &InventoryRow, total: u64) -> View {
        let e = &item.entry;
        let c = colors();
        let scope = scope_label(&e.account_scope, &self.language);
        let scope = match &e.registry_view {
            Some(wcleaner_core::RegistryView::X64) => format!("{scope}  ·  Win64"),
            Some(wcleaner_core::RegistryView::X86) => format!("{scope}  ·  Win32"),
            None => scope.to_owned(),
        };
        let head = row()
            .items_center()
            .w_full()
            .min_h(48.)
            .gap(space::GROUP)
            .child(self.program_icon(item, true))
            .child(
                column()
                    .min_w(0.)
                    .grow()
                    .flex_basis(0.)
                    .gap(space::TIGHT)
                    .child(
                        text(e.display_name.clone())
                            .text_size(scaled_font(17.))
                            .font_weight(600)
                            .text_color(rgb(c.primary))
                            .text_wrap(true)
                            .w_full(),
                    )
                    .child(
                        text(value_or_dash(e.publisher.clone().unwrap_or_default()))
                            .text_size(scaled_font(13.))
                            .text_color(rgb(c.muted))
                            .text_wrap(true)
                            .w_full(),
                    ),
            );
        let account = column()
            .min_w(0.)
            .grow()
            .gap(space::TIGHT)
            .child(
                heading(value_or_dash(format_size(e.size_bytes)), 23.)
                    .w_full()
                    .text_wrap(true),
            )
            .child(
                text(scope)
                    .text_size(scaled_font(13.))
                    .text_color(rgb(c.secondary))
                    .w_full()
                    .text_wrap(true),
            );
        let ring = footprint_ring(
            disk_share(e.size_bytes, total),
            self.t(
                "Share of visible program sizes",
                "Anteil der sichtbaren Programmgrößen",
            ),
        );
        let stats = row()
            .items_center()
            .w_full()
            .gap(space::PANEL)
            .when_container(Query::new().max_w(scaled_font(208.)), |s| {
                s.flex_col().items_start()
            })
            .child(ring)
            .child(account);
        column()
            .w_full()
            .shrink_0()
            .gap(space::PANEL)
            .child(head)
            .child(rule())
            .child(stats)
            .child(ownership_note(item, &self.language))
            .child(rule())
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
                    .text_wrap(true)
                    .text_size(scaled_font(13.))
                    .line_height(scaled_font(20.))
                    .text_color(rgb(c.secondary)),
            );
        }
        let editor = text_input(
            self.t("Add or replace note", "Notiz bearbeiten"),
            comment.clone(),
        )
        .min_w(0.)
        .flex_basis(0.)
        .grow()
        .bg(c.fill(c.elevated))
        .text_size(scaled_font(12.))
        .rounded(6.)
        .border(1.)
        .border_color(rgb(c.border))
        .p(space::RELATED)
        .text_color(rgb(c.primary))
        .placeholder(self.t("Add or replace note", "Notiz bearbeiten"))
        .placeholder_color(rgb(c.muted));
        let title = tr(&self.language, "programs.set-comment");
        let save = control(&title, false)
            .px(space::RELATED)
            .min_h(scaled_font(28.).max(36.))
            .shrink_0()
            .child(icon("check", c.primary, 16.))
            .child(
                text(self.t("Save", "Speichern"))
                    .text_size(scaled_font(13.))
                    .font_weight(500)
                    .when_container(Query::new().max_w(scaled_font(288.)), |s| s.hidden()),
            )
            .on_click(move || {
                let value = comment.with_untracked(Clone::clone);
                if try_mutate_view_state(&state, &status, |s| {
                    s.set_comment(&id, &value).map(|_| ())
                }) {
                    comment.set(String::new());
                }
            })
            .tooltip(title);
        body.child(
            row()
                .w_full()
                .gap(space::RELATED)
                .items_center()
                .child(editor)
                .child(save),
        )
    }

    pub(super) fn inspector(
        &self,
        item: &InventoryRow,
        total: u64,
        comment: Signal<String>,
    ) -> View {
        let lang = &self.language;
        let e = &item.entry;
        let mut info = column()
            .w_full()
            .min_w(0.)
            .container()
            .p(space::SECTION)
            .gap(space::SECTION)
            .child(self.hero_panel(item, total));
        // A selection is a review queue, never consent to run a vendor
        // command.
        if let Some(exec) = self.exec.clone() {
            let status = self.status.clone();
            let entry = e.clone();
            let catalog_tasks = exec.tasks.clone();
            let catalog_language = lang.to_string();
            let actions = row()
                .w_full()
                .gap(space::RELATED)
                .flex_wrap()
                .when_container(Query::new().max_w(scaled_font(220.)), |s| {
                    s.flex_col().items_stretch()
                })
                .child(
                    action(tr(lang, "programs.catalog"))
                        .disabled(exec.running.get())
                        .on_click(move || {
                            if crate::fixture::current().is_some() {
                                return;
                            }
                            // Loading/validating the cached signed catalog can
                            // hash and parse megabytes; keep it off the UI thread.
                            let status = status.clone();
                            let entry = entry.clone();
                            let language = catalog_language.clone();
                            status.set(format!(
                                "{}…",
                                wcleaner_core::resources::tr(&language, "programs.catalog")
                            ));
                            let outcome: std::sync::Arc<std::sync::Mutex<Option<String>>> =
                                std::sync::Arc::new(std::sync::Mutex::new(None));
                            let outcome_worker = outcome.clone();
                            std::thread::spawn(move || {
                                let result = match_catalog_entry(&entry);
                                *outcome_worker.lock().unwrap() = Some(result);
                            });
                            catalog_tasks.spawn(async move {
                                loop {
                                    zgx::timer::sleep(std::time::Duration::from_millis(50)).await;
                                    let result = outcome.lock().unwrap().clone();
                                    if let Some(result) = result {
                                        status.set(result);
                                        return;
                                    }
                                }
                            });
                        }),
                )
                .child(uninstall_action(item, exec, lang));
            info = info.child(actions);
        }
        info = info
            .child(field(
                self.t("Install location", "Installationsort"),
                e.install_location.as_deref().unwrap_or_default(),
            ))
            .child(field(
                self.t("Registry key", "Registrierungsschlüssel"),
                e.registry_key.as_deref().unwrap_or_default(),
            ))
            .child(field(
                self.t("Vendor uninstaller", "Deinstallationsbefehl"),
                e.uninstall_command.as_deref().unwrap_or_default(),
            ))
            .child(self.note_editor(item, comment));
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
            flags.push(tr(lang, "programs.badge-system"));
        }
        if e.hidden {
            flags.push(tr(lang, "programs.badge-hidden"));
        }
        info = info.child(field(&tr(lang, "column.type"), flags.join(" · ")));
        self.side_scroll(crate::motion::inspector(info, motion_key(&e.stable_id)))
    }

    /// The pane to the right of every Programs page, or under it when narrow.
    fn side_scroll(&self, content: View) -> View {
        let c = colors();
        scroll(self.inspector_scroll.clone())
            .id("program-inspector")
            .scrollbar(true)
            .scrollbar_style(crate::precision::rail())
            // Give long paths and actions room without letting the inspector
            // consume the virtual list on small displays.
            .w_percent(28.)
            .min_w(scaled_font(320.).clamp(320., 420.))
            .max_w(560.)
            .shrink_0()
            .h_full()
            .min_h(0.)
            .border_edges(zgx::scene::Insets {
                left: 1.,
                ..Default::default()
            })
            .border_color(rgb(c.border))
            .when_container(Query::new().max_w(1052.), |s| s.min_w(0.).w(272.))
            .when_container(narrow(), |s| {
                s.min_w(0.)
                    .max_w_percent(100.)
                    .w_full()
                    .h_percent(38.)
                    .border_edges(zgx::scene::Insets {
                        top: 1.,
                        ..Default::default()
                    })
            })
            .child(content)
    }

    pub(super) fn side_pane(&self, content: View, id: &str) -> View {
        self.side_scroll(
            content
                .id(id.to_owned())
                .p(space::SECTION)
                .shrink_0()
                .min_w(0.),
        )
    }

    /// What is ticked, in the order of the list, each with its own way out.
    pub(super) fn selection_pane(&self, projection: &InventoryProjection, count: usize) -> View {
        const SHOWN: usize = 30;
        let c = colors();
        let selected = visible_rows(projection)
            .filter(|row| row.selected)
            .collect::<Vec<_>>();
        let total = selected
            .iter()
            .filter_map(|row| row.entry.size_bytes)
            .fold(0u64, u64::saturating_add);
        let line = |label: String, ink: u32| {
            text(label)
                .text_size(scaled_font(13.))
                .line_height(scaled_font(19.))
                .text_color(rgb(ink))
                .text_wrap(true)
        };
        let mut pane = column().w_full().gap(space::GROUP).child(
            row()
                .items_center()
                .flex_wrap()
                .gap(space::RELATED)
                .child(heading(count.to_string(), 34.))
                .child(line(self.t("selected", "ausgewählt").into(), c.secondary)),
        );
        if total > 0 {
            pane = pane.child(line(
                format!(
                    "{} {}",
                    format_size(Some(total)),
                    self.t("on disk", "belegt")
                ),
                c.secondary,
            ));
        }
        if selected.len() < count {
            pane = pane.child(line(
                format!(
                    "{} {}",
                    count - selected.len(),
                    self.t(
                        "hidden by the search or a filter. They are not included.",
                        "durch Suche oder Filter verborgen und nicht enthalten.",
                    )
                ),
                c.caution,
            ));
        }
        pane = pane.child(rule());
        for item in selected.iter().take(SHOWN) {
            let id = item.entry.stable_id.clone();
            let label = wcleaner_core::resources::trf(
                &self.language,
                "programs.deselect-entry",
                &[&item.entry.display_name],
            );
            pane = pane.child(
                row()
                    .w_full()
                    .min_h(38.)
                    .items_center()
                    .gap(space::RELATED)
                    .child(self.program_icon(item, false).scale(0.74))
                    .child(
                        text(item.entry.display_name.clone())
                            .grow()
                            .flex_basis(0.)
                            .min_w(0.)
                            .truncate()
                            .text_size(scaled_font(13.))
                            .font_weight(500)
                            .text_color(rgb(c.primary)),
                    )
                    .child(
                        line(
                            value_or_dash(format_size(item.entry.size_bytes)),
                            c.secondary,
                        )
                        .shrink_0(),
                    )
                    .child(self.change(bulk::remove_button(label), false, move |view| {
                        view.selected_ids.remove(&id);
                    })),
            );
        }
        if selected.len() > SHOWN {
            pane = pane.child(line(
                format!(
                    "{} {}",
                    self.t("and", "und"),
                    match selected.len() - SHOWN {
                        1 => self.t("1 more", "1 weiteres").to_owned(),
                        n => format!("{n} {}", self.t("more", "weitere")),
                    }
                ),
                c.secondary,
            ));
        }
        self.side_pane(
            pane.child(rule()).child(line(
                self.t(
                    "You will see the full list and approve it before anything is uninstalled.",
                    "Sie sehen die ganze Liste und geben sie frei, bevor etwas deinstalliert wird.",
                )
                .into(),
                c.secondary,
            )),
            "program-selection",
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disk_share_is_bounded_and_does_not_make_up_unknown_values() {
        assert_eq!(disk_share(None, 128), None);
        assert_eq!(disk_share(Some(0), 0), None);
        assert_eq!(disk_share(Some(0), 256), Some(0.));
        assert_eq!(disk_share(Some(64), 256), Some(0.25));
        assert_eq!(disk_share(Some(1024), 512), Some(1.));
    }
}
