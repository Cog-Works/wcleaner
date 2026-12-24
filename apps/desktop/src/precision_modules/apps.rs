use super::*;

fn window_key(window: &wcleaner_windows::HunterWindowIdentity) -> String {
    format!(
        "{}:{}:{:?}",
        window.hwnd, window.process_id, window.creation_filetime
    )
}

fn executable_name(path: &str) -> &str {
    path.rsplit(['/', '\\'])
        .find(|s| !s.is_empty())
        .unwrap_or(path)
}

// A process match alone is not an install identity. Resolve against the
// same inventory used by Programs and reject stale, missing or duplicate IDs.
fn matched_install(exec: &DesktopExec, id: &str) -> Option<InstallEntry> {
    exec.data
        .with_untracked(|data| {
            data.entries
                .iter()
                .find(|entry| entry.stable_id == id)
                .map(|entry| (**entry).clone())
        })
        .filter(|entry| crate::programs::is_current(exec, entry))
}

fn install_caption(entry: &InstallEntry, language: &str) -> String {
    let mut parts = vec![crate::programs::scope_label(&entry.account_scope, language).to_owned()];
    if let Some(view) = &entry.registry_view {
        // A registry view is not a proof of executable architecture.
        let view = match view {
            wcleaner_core::RegistryView::X64 => "x64",
            wcleaner_core::RegistryView::X86 => "x86",
        };
        parts.push(format!(
            "{} {view}",
            copy(language, "Registry", "Registrierung")
        ));
    }
    if let Some(version) = entry.version.as_deref().filter(|s| !s.trim().is_empty()) {
        parts.push(format!("Version {version}"));
    }
    parts.join("   ·   ")
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn hunter_windows_list(
    entries: Rc<Vec<wcleaner_windows::HunterWindowIdentity>>,
    search: &str,
    exec: Option<Rc<DesktopExec>>,
    armed_uninstall: Signal<Option<String>>,
    language: &str,
    offset: Signal<f32>,
    programs: Option<(Signal<DesktopModule>, Signal<String>)>,
    window_selection: Signal<Option<String>>,
) -> View {
    let c = colors();
    let windows = entries
        .iter()
        .filter(|window| {
            search.is_empty()
                || window.title.to_lowercase().contains(search)
                || window.process_id.to_string().contains(search)
                || window
                    .process_path
                    .as_deref()
                    .unwrap_or("")
                    .to_lowercase()
                    .contains(search)
                || window
                    .install_matches
                    .iter()
                    .any(|matched| matched.display_name.to_lowercase().contains(search))
        })
        .take(200)
        .collect::<Vec<_>>();
    let focused = window_selection.with_untracked(|active| {
        windows
            .iter()
            .position(|w| active.as_ref() == Some(&window_key(w)))
            .unwrap_or_default()
    });
    // Match the three-card viewport in Pen. At larger text scales allow
    // room for two lines, while keeping the selected window in the viewport
    // when the host remounts this page to display its new target.
    let card_height = (scaled_font(44.) + 2. * space::SECTION + space::RELATED).max(100.);
    let mut cards = Vec::new();
    for (index, window) in windows.iter().enumerate() {
        let active = focused == index;
        let id = window_key(window);
        let select = window_selection.clone();
        let clear = armed_uninstall.clone();
        let fallback = tr(language, "picker.path-unknown");
        let path = window.process_path.as_deref().unwrap_or(&fallback);
        let exe = executable_name(path);
        cards.push(
            button()
                .w_full()
                .min_h(card_height)
                .shrink_0()
                .flex_row()
                .items_center()
                .gap(space::PANEL)
                .p(space::SECTION)
                .rounded(12.)
                .border_1()
                .bg(rgb(if active { c.accent_soft } else { c.sidebar }))
                .border_color(rgb(if active { c.accent } else { c.border }))
                .hover(move |s| {
                    if active {
                        s.brightness(1.04)
                    } else {
                        s.bg(rgb(c.hover))
                    }
                })
                .focus(move |s| s.outline(2., rgb(c.accent)).outline_offset(-2.))
                .selected_when(move || active)
                .accessible_label(format!(
                    "{} · {path} · PID {}",
                    window.title, window.process_id
                ))
                .on_click(move || {
                    if !active {
                        clear.set(None);
                        select.set(Some(id.clone()));
                    }
                })
                .child(glyph_tile("app-window", index, 40.))
                .child(
                    identity()
                        .gap(space::TIGHT)
                        .child(title(window.title.clone()).truncate())
                        .child(
                            note(format!("{exe}   ·   PID {}", window.process_id))
                                .text_color(rgb(c.muted))
                                .truncate(),
                        ),
                )
                .child(if active {
                    icon("circle-check", c.accent, 20.)
                } else {
                    icon("circle", c.muted, 20.)
                })
                .tooltip(path.to_owned()),
        );
    }
    let mut picker = split_body().gap(space::PANEL).child(
        cluster()
            .min_h(50.)
            .gap(space::GROUP)
            .child(headline(
                copy(language, "Detected windows", "Erkannte Fenster"),
                21.,
            ))
            .child(count_badge(cards.len())),
    );
    let target_id = windows.get(focused).map_or(0, |window| {
        // Motion is keyed on process identity, never on the row number.
        // A search that reorders windows should not replay the focus pulse.
        use std::hash::{DefaultHasher, Hash, Hasher};
        let mut hasher = DefaultHasher::new();
        (window.hwnd, window.process_id, window.creation_filetime).hash(&mut hasher);
        hasher.finish().max(1)
    });
    let mut target_panel = card()
        .w(466.)
        .max_w_percent(100.)
        .min_h(682.)
        .shrink_0()
        .min_w(0.)
        .gap(space::GROUP)
        .p(space::PAGE)
        .items_center()
        .justify_center()
        .bg(rgb(c.sidebar))
        .when_container(narrow(1072.), |s| s.w_full().min_h(0.).p(space::PANEL))
        .child(instrument(400., move |diameter| {
            crate::motion::reticle(diameter, target_id)
        }));
    if let Some(window) = windows.get(focused) {
        let count = cards.len().min(3);
        let stride = card_height + space::PANEL;
        let first = (focused + 1).saturating_sub(count);
        picker = picker.child(component(move |cx| {
            scroll(cx.state(first as f32 * stride))
                .w_full()
                .h(count as f32 * stride - space::PANEL)
                .scrollbar(true)
                .scrollbar_style(crate::precision::rail())
                .child(
                    column()
                        .w_full()
                        .shrink_0()
                        .gap(space::PANEL)
                        .children_vec(cards),
                )
        }));
        let pid = window.process_id;
        let path = window
            .process_path
            .clone()
            .unwrap_or_else(|| tr(language, "picker.path-unknown"));
        let executable = executable_name(&path).to_owned();
        let match_id = match window.install_matches.as_slice() {
            [matched] if !window.ambiguous && !matched.stable_id.trim().is_empty() => {
                Some(matched.stable_id.clone())
            }
            _ => None,
        };
        let target = if window.ambiguous || window.install_matches.len() > 1 {
            tr(language, "picker.ambiguous")
        } else {
            window
                .install_matches
                .first()
                .map(|item| item.display_name.clone())
                .unwrap_or_else(|| tr(language, "picker.no-inventory-match"))
        };

        let resolved = exec
            .as_ref()
            .zip(match_id.as_ref())
            .and_then(|(worker, id)| matched_install(worker, id));
        let publisher = resolved
            .as_ref()
            .and_then(|entry| entry.publisher.as_deref())
            .filter(|name| !name.trim().is_empty());
        let pid_caption = publisher.map_or_else(
            || format!("PID {pid}"),
            |name| format!("PID {pid}   ·   {name}"),
        );
        let caption = resolved
            .as_ref()
            .map(|entry| install_caption(entry, language));
        let state = if resolved.is_some() {
            seal(
                copy(language, "Read-only match", "Schreibgeschützter Treffer"),
                "shield-check",
                c.safe,
                c.safe_soft,
            )
        } else {
            seal(
                copy(language, "Unresolved", "Nicht zugeordnet"),
                "shield-alert",
                c.caution,
                c.caution_soft,
            )
        };
        target_panel = target_panel
            .child(
                headline(executable, 22.)
                    .max_w_percent(100.)
                    .truncate()
                    .tooltip(path.clone()),
            )
            .child(
                note(pid_caption)
                    .max_w_percent(100.)
                    .text_size(scaled_font(14.)),
            )
            .child(state);
        let inspect_label = copy(language, "Inspect leftovers", "Reste prüfen").to_owned();
        let inspect = if let Some(((worker, expected), (review, query))) =
            exec.clone().zip(resolved.clone()).zip(programs.clone())
        {
            let armed = armed_uninstall.clone();
            let revision = worker.data.with_untracked(|data| data.revision);
            let resolution_error = tr(language, "picker.no-inventory-match");
            icon_action("scan-search", inspect_label, true)
                .min_h(44.)
                .on_click(move || {
                    if worker.data.with_untracked(|data| data.revision != revision)
                        || !crate::programs::is_current(&worker, &expected)
                    {
                        worker.status.set(resolution_error.clone());
                        return;
                    }
                    let entry = expected.clone();
                    query.set(String::new());
                    worker.focused_program.set(Some(entry.stable_id.clone()));
                    review.set(DesktopModule::Programs);
                    worker.open_review(entry, &armed);
                })
        } else {
            icon_action("scan-search", inspect_label, true)
                .min_h(44.)
                .disabled(true)
        };
        // A recycled PID must never redirect an approval to another process.
        let proof = match_id.zip(window.creation_filetime.filter(|stamp| *stamp != 0));
        let unsigned = exec
            .as_ref()
            .zip(resolved.as_ref())
            .and_then(|(exec, entry)| crate::programs::unsigned_uninstall(exec, entry));
        let unsigned_warning = resolved
            .as_ref()
            .filter(|_| unsigned.is_some())
            .map(|entry| {
                wcleaner_core::resources::trf(
                    language,
                    "programs.unsigned-armed",
                    &[&entry.display_name],
                )
            });
        let operation_language = language.to_owned();
        let uninstall = guarded(
            &exec,
            &armed_uninstall,
            // The approved file is part of the key, so a confirmation armed
            // before the unsigned warning cannot approve it.
            format!("hunter:{}:{proof:?}:{unsigned:?}", window_key(window)),
            [
                tr(language, "action.uninstall"),
                tr(
                    language,
                    if unsigned.is_some() {
                        "action.confirm-unsigned-uninstall"
                    } else {
                        "action.confirm-uninstall"
                    },
                ),
            ],
            proof.is_some() && resolved.is_some(),
            move |exec| {
                let Some(entry) = resolved
                    .clone()
                    .filter(|entry| crate::programs::is_current(exec, entry))
                else {
                    return;
                };
                let Some((stable_id, created)) = proof.clone() else {
                    return;
                };
                let approved_unsigned = unsigned.clone();
                let language = operation_language.clone();
                spawn_desktop_report(
                    exec,
                    format!("Running hunter uninstall for pid {pid}..."),
                    move || {
                        execute_hunter_uninstall(
                            pid,
                            created,
                            stable_id,
                            approved_unsigned.as_deref(),
                        )
                        .map(|outcome| {
                            crate::programs::vendor_uninstall_report(&entry, &language, outcome)
                        })
                    },
                    |exec, unsigned| {
                        exec.unsigned_uninstall.set(unsigned);
                    },
                )
            },
        );

        let mut details = column()
            .w_full()
            .gap(space::PANEL)
            .child(line())
            .child(
                note(copy(language, "MATCHED PROGRAM", "ZUGEORDNETES PROGRAMM"))
                    .font_weight(600)
                    .text_size(scaled_font(12.))
                    .text_color(rgb(c.muted)),
            )
            .child(headline(target, 20.))
            .child(
                note(caption.unwrap_or_else(|| path.clone()))
                    .text_size(scaled_font(14.))
                    .tooltip(path),
            )
            .child(cluster().w_full().child(inspect).child(uninstall));
        if let Some(warning) = unsigned_warning {
            details = details.child(note(warning).text_color(rgb(c.danger)));
        }
        picker = picker.child(details);
    } else {
        picker = picker.child(records(cards, search, language));
    }
    page(
        copy(language, "Hunter Mode", "Jägermodus"),
        copy(
            language,
            "Select an open window to identify the installed program behind it.",
            "Wählen Sie ein offenes Fenster, um das zugehörige Programm zu identifizieren.",
        ),
        Some(refresh_control(
            &exec,
            language,
            copy(language, "Refresh windows", "Fenster aktualisieren"),
        )),
        offset,
        split().child(target_panel).child(picker),
    )
}

/// Installed packages carry identity and removal evidence, but neither a
/// verified disk footprint nor machine provisioning data. The bar therefore
/// reports the actual number of packages in each mutually exclusive group.
fn package_summary(counts: [u64; 4], labels: [&str; 4], language: &str) -> View {
    let total = counts.iter().sum::<u64>();
    let proportions = std::array::from_fn::<_, 4, _>(|i| (counts[i], swatch(i).0));
    let mut key = cluster().w_full().justify_between();
    for (index, label) in labels.iter().enumerate() {
        if counts[index] > 0 {
            key = key.child(legend(
                format!("{} {label}", counts[index]),
                swatch(index).0,
            ));
        }
    }
    card()
        .min_h(144.)
        .gap(space::PANEL)
        .px(space::PAGE)
        .py(space::SECTION)
        .justify_center()
        .child(
            cluster()
                .w_full()
                .min_h(34.)
                .child(headline(total.to_string(), 25.))
                .child(
                    note(copy(language, "packages shown", "angezeigte Pakete"))
                        .text_size(scaled_font(14.)),
                )
                .child(div().grow())
                .child(
                    note(format!(
                        "{} {}   ·   {} {}",
                        counts[0],
                        copy(language, "removable", "entfernbar"),
                        total - counts[0],
                        copy(language, "protected", "geschützt")
                    ))
                    .text_size(scaled_font(14.)),
                ),
        )
        .child(distribution(&proportions))
        .child(key)
}

fn package_glyph(name: &str) -> &'static str {
    let name = name.to_lowercase();
    if name.contains("clipchamp") || name.contains("video") {
        "clapperboard"
    } else if name.contains("xbox") || name.contains("gaming") {
        "gamepad-2"
    } else if name.contains("terminal") {
        "terminal"
    } else if name.contains("news") {
        "newspaper"
    } else {
        "package"
    }
}

pub(crate) fn windows_apps_list(
    entries: Rc<Vec<wcleaner_windows::StoreAppEntry>>,
    search: &str,
    exec: Option<Rc<DesktopExec>>,
    armed_removal: Signal<Option<String>>,
    language: &str,
    offset: Signal<f32>,
) -> View {
    let c = colors();
    let removability = wcleaner_windows::store_app_removability_index(&entries);
    let mut rows = Vec::new();
    let mut counts = [0_u64; 4];
    let labels = [
        copy(language, "User", "Benutzer"),
        copy(language, "System", "System"),
        copy(language, "Framework", "Framework"),
        copy(language, "Other protected", "Weitere geschützte"),
    ];
    for entry in entries
        .iter()
        .filter(|entry| {
            search.is_empty()
                || entry.name.to_lowercase().contains(search)
                || entry.publisher.to_lowercase().contains(search)
                || entry.package_full_name.to_lowercase().contains(search)
        })
        .take(200)
    {
        let protection = removability
            .get(entry.package_full_name.as_str())
            .and_then(|result| result.as_ref().err())
            .cloned();
        let group = if protection.is_none() {
            0
        } else if entry.framework {
            2
        } else if entry.system_app {
            1
        } else {
            3
        };
        counts[group] += 1;
        let status = match &protection {
            Some(reason) => seal(
                tr(language, "storeapps.protected"),
                "lock-keyhole",
                c.caution,
                c.caution_soft,
            )
            .tooltip(reason.clone()),
            None => active_badge(copy(language, "Removable", "Entfernbar"), true),
        };
        let mut controls = table_cell(STATUS_WIDTH);
        if protection.is_none() && exec.is_some() {
            let package = entry.package_full_name.clone();
            let in_progress = trf(language, "storeapps.removing", &[&package]);
            controls = controls.child(guarded(
                &exec,
                &armed_removal,
                format!("app:{package}"),
                [
                    tr(language, "storeapps.remove"),
                    tr(language, "storeapps.confirm-removal"),
                ],
                true,
                move |exec| {
                    let package = package.clone();
                    spawn_autoruns_operation(exec, in_progress.clone(), move || {
                        execute_store_app_removal(&package)
                    });
                },
            ));
        }
        if protection.is_some() || exec.is_none() {
            controls = controls.child(status);
        }
        let id = entry.package_full_name.clone();
        let label = labels[group];
        let info = identity()
            .child(title(entry.name.clone()))
            .child(note(id.clone()).truncate().tooltip(id));
        rows.push(
            record()
                .min_h(92.)
                .child(record_identity(
                    glyph_tile(package_glyph(&entry.name), rows.len(), 46.),
                    info,
                ))
                .child(
                    table_cell(210.)
                        .gap(space::TIGHT)
                        .child(note(label).text_size(scaled_font(14.)))
                        .child(note(entry.version.clone()).text_color(rgb(c.muted))),
                )
                .child(controls),
        );
    }
    let mut body = stack();
    if !rows.is_empty() {
        body = body.child(package_summary(counts, labels, language));
    }
    let header = table_header(
        [
            copy(language, "Package", "Paket"),
            copy(language, "Scope", "Bereich"),
            copy(language, "Status", "Status"),
        ],
        210.,
        false,
    );
    page(
        copy(language, "Windows Apps", "Windows-Apps"),
        copy(
            language,
            "Review Store apps installed for your account and protected Windows components.",
            "Store-Apps Ihres Kontos und geschützte Windows-Komponenten prüfen.",
        ),
        Some(refresh(&exec, language)),
        offset,
        body.child(table(header, rows, search, language))
            .child(notice(
                "info",
                c.muted,
                copy(
                    language,
                    "Only eligible user packages can be removed. Showing up to 200 matches.",
                    "Nur zulässige Benutzerpakete können entfernt werden. Maximal 200 Treffer.",
                ),
            )),
    )
}

fn browser_tab(kind: &wcleaner_browser::BrowserKind) -> usize {
    use wcleaner_browser::BrowserKind::*;
    match kind {
        Edge => 1,
        Chrome => 2,
        Firefox => 3,
        Opera => 4,
        InternetExplorer => 5,
    }
}

pub(crate) fn browser_extensions_list(
    report: Rc<wcleaner_browser::BrowserInventoryReport>,
    search: &str,
    exec: Option<Rc<DesktopExec>>,
    armed_removal: Signal<Option<String>>,
    language: &str,
    offset: Signal<f32>,
    tab: Signal<usize>,
) -> View {
    let c = colors();
    let mut rows = Vec::new();
    let mut filters = tabs();
    let current = tab.with_untracked(|tab| *tab);
    let labels = [
        copy(language, "All profiles", "Alle Profile"),
        "Edge",
        "Chrome",
        "Firefox",
        "Opera",
        "Internet Explorer",
    ];
    for (index, label) in labels.into_iter().enumerate() {
        if index > 3
            && current != index
            && !report
                .extensions
                .iter()
                .any(|e| browser_tab(&e.browser) == index)
        {
            continue;
        }
        let selection = tab.clone();
        let clear = armed_removal.clone();
        let scroll = offset.clone();
        filters = filters.child(choice(label, current == index).on_click(move || {
            clear.set(None);
            scroll.set(0.);
            selection.set(index);
        }));
    }
    for entry in report
        .extensions
        .iter()
        .filter(|entry| current == 0 || browser_tab(&entry.browser) == current)
        .filter(|entry| {
            search.is_empty()
                || entry
                    .name
                    .as_deref()
                    .unwrap_or(&entry.extension_id)
                    .to_lowercase()
                    .contains(search)
                || entry.extension_id.to_lowercase().contains(search)
                || entry
                    .profile_name
                    .as_deref()
                    .unwrap_or(&entry.profile_id)
                    .to_lowercase()
                    .contains(search)
                || format!("{:?}", entry.browser)
                    .to_lowercase()
                    .contains(search)
        })
        .take(200)
    {
        let profile = entry.profile_name.as_ref().unwrap_or(&entry.profile_id);
        let name = entry
            .name
            .clone()
            .unwrap_or_else(|| entry.extension_id.clone());
        let version = entry
            .version
            .as_ref()
            .map(|version| format!("    /    v{version}"))
            .unwrap_or_default();
        let profile_line = format!(
            "{} · {profile}{version}",
            labels[browser_tab(&entry.browser)]
        );
        let status = if entry.managed_or_policy {
            badge(
                copy(language, "Managed", "Verwaltet"),
                c.caution,
                c.caution_soft,
            )
        } else {
            active_badge(
                tr(
                    language,
                    if entry.enabled {
                        "autoruns.enabled"
                    } else {
                        "autoruns.disabled"
                    },
                ),
                entry.enabled,
            )
        };
        let mut controls = table_cell(STATUS_WIDTH).gap(space::RELATED).child(status);
        // Firefox only; Chromium's Secure Preferences is tamper-signed.
        if entry.browser == wcleaner_browser::BrowserKind::Firefox
            && !entry.managed_or_policy
            && !entry.stable_id.trim().is_empty()
            && exec.is_some()
        {
            let id = entry.stable_id.clone();
            controls = controls.child(guarded(
                &exec,
                &armed_removal,
                format!("extension:{id}"),
                [
                    tr(language, "storeapps.remove"),
                    tr(language, "storeapps.confirm-removal"),
                ],
                true,
                move |exec| {
                    let id = id.clone();
                    spawn_autoruns_operation(
                        exec,
                        format!("Removing Firefox extension {id}..."),
                        move || execute_firefox_extension_removal(&id),
                    );
                },
            ));
        }
        let id = entry.extension_id.clone();
        let description = name.to_lowercase();
        let glyph = if description.contains("pdf") {
            "file-text"
        } else if entry.managed_or_policy || description.contains("block") {
            "shield"
        } else if description.contains("developer") || description.contains("devtools") {
            "code-xml"
        } else {
            "puzzle"
        };
        rows.push(
            record()
                .child(record_identity(
                    glyph_tile(glyph, rows.len(), 46.),
                    identity().child(title(name)).child(note(profile_line)),
                ))
                .child(
                    table_cell(280.).child(
                        note(id.clone())
                            .text_size(scaled_font(14.))
                            .truncate()
                            .max_w_percent(100.)
                            .tooltip(id),
                    ),
                )
                .child(controls),
        );
    }
    let header = table_header(
        [
            copy(language, "Extension", "Erweiterung"),
            copy(language, "Extension ID", "Erweiterungs-ID"),
            "Status",
        ],
        280.,
        false,
    );
    let mut body = stack().child(filters).child(table(header,rows,search,language))
        .child(notice("shield-alert",c.caution,copy(language,
            "Only unmanaged Firefox extensions can be removed here. Review permissions in the browser before granting access.",
            "Nur nicht verwaltete Firefox-Erweiterungen lassen sich hier entfernen. Berechtigungen im Browser prüfen.")));
    if !report.issues.is_empty() {
        body = body.child(notice(
            "info",
            c.caution,
            format!(
                "{}: {}",
                copy(
                    language,
                    "Browser inventory incomplete",
                    "Browserinventar unvollständig"
                ),
                report.issues.len()
            ),
        ));
    }
    page(
        copy(language, "Browser Extensions", "Browser-Erweiterungen"),
        copy(
            language,
            "Inspect browser extensions by profile before making changes.",
            "Browser-Erweiterungen vor Änderungen nach Profil prüfen.",
        ),
        Some(refresh(&exec, language)),
        offset,
        body,
    )
}
