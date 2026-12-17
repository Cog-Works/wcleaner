use super::*;

pub(crate) fn hunter_windows_list(
    entries: Rc<Vec<wcleaner_windows::HunterWindowIdentity>>,
    search: &str,
    exec: Option<Rc<DesktopExec>>,
    armed_uninstall: Signal<Option<String>>,
    language: &str,
    offset: Signal<f32>,
    programs: Option<(Signal<DesktopModule>, Signal<String>)>,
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
        .take(200);
    let mut cards = Vec::new();
    for window in windows {
        let pid = window.process_id;
        let path = window
            .process_path
            .clone()
            .unwrap_or_else(|| tr(language, "picker.path-unknown"));
        let executable = path.rsplit(['/', '\\']).next().unwrap_or(&path).to_string();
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
        let inspect_label = copy(language, "Inspect Leftovers", "Reste prüfen").to_owned();
        let inspect = if let Some(((worker, id), (review, query))) =
            exec.clone().zip(match_id.clone()).zip(programs.clone())
        {
            let armed = armed_uninstall.clone();
            let revision = worker.data.with_untracked(|data| data.revision);
            let resolution_error = tr(language, "picker.no-inventory-match");
            action(inspect_label).grow().on_click(move || {
                let entry = worker.data.with_untracked(|data| {
                    if data.revision != revision {
                        return None;
                    }
                    let mut matches = data
                        .entries
                        .iter()
                        .filter(|candidate| candidate.stable_id == id);
                    let candidate = matches.next()?;
                    matches.next().is_none().then(|| candidate.clone())
                });
                let Some(entry) = entry else {
                    worker.status.set(resolution_error.clone());
                    return;
                };
                if worker.running.with_untracked(|busy| *busy) {
                    return;
                }
                query.set(String::new());
                worker.focused_program.set(Some(id.clone()));
                review.set(DesktopModule::Programs);
                worker.open_review(entry, &armed);
            })
        } else {
            action(inspect_label).disabled(true).grow()
        };
        // A recycled PID must never redirect an approval to another process.
        let proof = match_id.zip(window.creation_filetime.filter(|stamp| *stamp != 0));
        let uninstall = guarded(
            &exec,
            &armed_uninstall,
            format!("hunter:{pid}:{proof:?}"),
            [
                tr(language, "action.uninstall"),
                tr(language, "action.confirm-uninstall"),
            ],
            proof.is_some(),
            move |exec| {
                let Some((stable_id, created)) = proof.clone() else {
                    return;
                };
                spawn_autoruns_operation(
                    exec,
                    format!("Running hunter uninstall for pid {pid}..."),
                    move || execute_hunter_uninstall(pid, created, stable_id),
                )
            },
        );
        cards.push(
            card()
                .p(space::PANEL)
                .gap(space::GROUP)
                .min_w(0.)
                .child(
                    cluster()
                        .justify_between()
                        .child(mono(format!("PID {pid}"), 11., c.secondary))
                        .child(active_badge(executable, false)),
                )
                .child(
                    column()
                        .gap(space::TIGHT)
                        .grow()
                        .child(
                            title(window.title.clone())
                                .text_size(scaled_font(14.))
                                .font_weight(600),
                        )
                        .child(note(target))
                        .child(
                            mono(path.clone(), 11., c.secondary)
                                .text_wrap(false)
                                .truncate()
                                .tooltip(path),
                        ),
                )
                .child(cluster().child(inspect).child(uninstall)),
        );
    }
    let info = card().relative().child(dither(c.accent))
        .child(item().py(space::PANEL)
            .child(row().size(40., 40.).bg(rgb(c.accent_soft)).rounded(space::RELATED)
                .items_center().justify_center().child(icon("crosshair", c.accent, 20.)))
            .child(identity()
                .child(title(copy(language, "Desktop Target Picker", "Fensterauswahl")).font_weight(600))
                .child(note(copy(language,
                    "Inspect a matched app without changing it. Only unambiguous matches can uninstall.",
                    "Prüfen ohne Änderung. Nur eindeutige Treffer können deinstalliert werden."))))
            .child(active_badge(format!("{} / 200 · {}", cards.len(), copy(language, "Read-only inspection", "Schreibgeschützt prüfen")), true)));
    let body = if cards.is_empty() {
        records(cards, search, language)
    } else {
        grid(3).children_vec(cards)
    };
    page(
        copy(language, "Hunter Mode", "Jägermodus"),
        copy(
            language,
            "Find the process and installed app behind a running window.",
            "Prozess und installiertes Programm eines Fensters ermitteln.",
        ),
        None,
        offset,
        stack().child(info).child(body),
    )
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
    let mut rows = Vec::new();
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
        let protection =
            wcleaner_windows::validate_store_app_removable_with_inventory(entry, &entries).err();
        let status = match &protection {
            Some(reason) => badge(
                tr(
                    language,
                    if entry.framework {
                        "storeapps.framework"
                    } else {
                        "storeapps.protected"
                    },
                ),
                c.caution,
                c.caution_soft,
            )
            .tooltip(reason.clone()),
            None => active_badge(copy(language, "User", "Benutzer"), false),
        };
        let mut controls =
            cluster()
                .child(status)
                .child(mono(entry.version.clone(), 12., c.secondary));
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
        rows.push(
            item()
                .child(identity().child(title(entry.name.clone())).child(mono(
                    entry.package_full_name.clone(),
                    11.,
                    c.secondary,
                )))
                .child(controls),
        );
    }
    page(
        copy(
            language,
            "Windows Apps (Store / UWP)",
            "Windows-Apps (Store / UWP)",
        ),
        format!(
            "{} · {} {} (200 max)",
            copy(
                language,
                "Only eligible user packages can be removed",
                "Nur zulässige Benutzerpakete können entfernt werden"
            ),
            rows.len(),
            copy(language, "shown", "sichtbar")
        ),
        None,
        offset,
        records(rows, search, language),
    )
}

pub(crate) fn browser_extensions_list(
    report: Rc<wcleaner_browser::BrowserInventoryReport>,
    search: &str,
    exec: Option<Rc<DesktopExec>>,
    armed_removal: Signal<Option<String>>,
    language: &str,
    offset: Signal<f32>,
) -> View {
    let c = colors();
    let mut rows = Vec::new();
    for entry in report
        .extensions
        .iter()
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
        let mut name = cluster().child(title(
            entry
                .name
                .clone()
                .unwrap_or_else(|| entry.extension_id.clone()),
        ));
        if let Some(version) = &entry.version {
            name = name.child(mono(format!("v{version}"), 11., c.secondary));
        }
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
        let mut controls = cluster().child(status);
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
        rows.push(
            item()
                .child(identity().child(name).child(note(format!(
                    "{:?} · {profile} · {}",
                    entry.browser, entry.extension_id
                ))))
                .child(controls),
        );
    }
    page(
        copy(language, "Browser Extensions", "Browser-Erweiterungen"),
        trf(
            language,
            "extensions.counts-note",
            &[&rows.len().to_string()],
        ),
        None,
        offset,
        records(rows, search, language),
    )
}
