use super::*;

fn uninstall_action(
    inventory_row: &InventoryRow,
    exec: Rc<DesktopExec>,
    armed_uninstall: Signal<Option<String>>,
    language: &str,
) -> View {
    let entry = inventory_row.entry.clone();
    let stable_id = vendor_key(&entry);
    let operation_language = language.to_owned();
    let armed_now =
        armed_uninstall.with_untracked(|armed| armed.as_deref() == Some(stable_id.as_str()));
    let armed_state = armed_uninstall.clone();
    let unsigned = unsigned_uninstall(&exec, &entry).is_some();
    let label = tr(
        language,
        if armed_now && unsigned {
            "action.confirm-unsigned-uninstall"
        } else if armed_now {
            "action.confirm-uninstall"
        } else {
            "action.uninstall"
        },
    );
    let c = colors();
    let disabled = exec.running.get() || !has_vendor_command(&entry);
    let title = entry.display_name.clone();
    let approve = control(&label, false)
        .max_w_percent(100.)
        .child(
            text(label)
                .min_w(0.)
                .text_wrap(true)
                .text_size(scaled_font(14.))
                .font_weight(600),
        )
        .disabled(disabled)
        .text_color(rgb(c.danger))
        .border_color(rgb(if armed_now { c.danger } else { c.border }))
        .bg(rgb(if armed_now { c.danger_soft } else { c.surface }))
        .on_click(move || {
            if !is_current(&exec, &entry) || crate::fixture::current().is_some() {
                armed_state.set(None);
                return;
            }
            // A second click delivered to the old button in the same
            // frame can only arm the confirmation, never execute it.
            if !armed_now {
                armed_state.set(Some(stable_id.clone()));
                return;
            }
            execute_confirmed_vendor_uninstall(&exec, &entry, &armed_state, &operation_language);
        });
    if !armed_now {
        return approve;
    }
    let message = if unsigned {
        wcleaner_core::resources::trf(language, "programs.unsigned-armed", &[&title])
    } else {
        let question = phrase(
            language,
            "Start the vendor uninstaller for",
            "Deinstallation starten für",
        );
        format!("{question} {title}?")
    };
    column()
        .w_full()
        .gap(space::RELATED)
        .p(space::GROUP)
        .bg(rgb(c.danger_soft))
        .rounded(8.)
        .child(
            text(message)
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
        .bg(rgb(c.canvas))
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
        let c = colors();
        let lang = &self.language;
        let e = &item.entry;
        let mut info = column()
            .w_full()
            .min_w(0.)
            .container()
            .p(space::SECTION)
            .gap(space::SECTION)
            .child(self.hero_panel(item, total));
        // A selection remains a review queue, never consent to run a
        // vendor command. The user confirms one visible app at a time.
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
                .child(uninstall_action(item, exec, self.armed.clone(), lang));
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
        scroll(self.inspector_scroll.clone())
            .id("program-inspector")
            .scrollbar(true)
            .scrollbar_style(crate::precision::rail())
            // Give long paths and actions room without letting the inspector
            // consume the virtual list on small displays.
            .w_percent(28.)
            .min_w(336.)
            .max_w(720.)
            .shrink_0()
            .h_full()
            .min_h(0.)
            .bg(rgb(c.surface))
            .border(1.)
            .rounded(16.)
            .border_color(rgb(c.border))
            .when_container(Query::new().max_w(1052.), |s| s.min_w(0.).w(264.))
            .when_container(narrow(), |s| {
                s.min_w(0.).max_w_percent(100.).w_full().h_percent(38.)
            })
            .child(crate::motion::inspector(info, motion_key(&e.stable_id)))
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
