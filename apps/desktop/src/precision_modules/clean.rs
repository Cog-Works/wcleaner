use super::*;
use std::collections::{BTreeMap, BTreeSet};
use wcleaner_core::CandidateDisposition;

/// The scanner returns a bounded temp scan, not whole-volume usage. Show only
/// that data. Other files and non-reclaimable bytes (e.g. hard links) are separate
/// from entries that require review and files eligible for automatic cleanup.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct ScanBytes {
    retained: u64,
    review: u64,
    eligible: u64,
}

fn scan_bytes(inventory: &JunkInventory) -> ScanBytes {
    let mut bytes = ScanBytes {
        eligible: inventory.eligible_bytes,
        retained: inventory.retained_bytes,
        ..Default::default()
    };
    for candidate in &inventory.rows {
        bytes.retained = bytes.retained.saturating_add(
            candidate
                .logical_bytes
                .saturating_sub(candidate.reclaimable_bytes),
        );
        if candidate.assessment.disposition != CandidateDisposition::Candidate {
            bytes.review = bytes.review.saturating_add(candidate.reclaimable_bytes);
        }
    }
    bytes
}

pub(super) const RESULT_LIMIT: usize = 200;

fn visible_files<'a>(
    inventory: &'a JunkInventory,
    search: &'a str,
) -> impl Iterator<Item = (usize, &'a wcleaner_scanner::FileCandidate)> + 'a {
    inventory
        .rows
        .iter()
        .enumerate()
        .filter(move |(_, file)| search.is_empty() || file.path.to_lowercase().contains(search))
        .take(RESULT_LIMIT)
}

/// A visual selection is never an approval. Index the actual inventory rows,
/// not the separately sorted and deduplicated target vector. Fail closed on
/// duplicates (even a hidden duplicate), unknown paths, links and directories.
pub(crate) fn junk_selection(inventory: &JunkInventory, search: &str) -> Vec<bool> {
    let allowed = inventory
        .automatic_targets
        .iter()
        .filter_map(|target| match target {
            wcleaner_core::CleanupTarget::File { path } => Some(path.as_str()),
            _ => None,
        })
        .collect::<BTreeSet<_>>();
    let mut occurrences = BTreeMap::new();
    for candidate in &inventory.rows {
        *occurrences
            .entry(wcleaner_core::normalize_path(&candidate.path))
            .or_insert(0usize) += 1;
    }
    let mut selected = vec![false; inventory.rows.len()];
    for (index, file) in visible_files(inventory, search) {
        selected[index] = !file.is_link
            && !file.is_directory
            && !file.path.trim().is_empty()
            && file.assessment.disposition == CandidateDisposition::Candidate
            && allowed.contains(file.path.as_str())
            && occurrences[&wcleaner_core::normalize_path(&file.path)] == 1
            && file.path.rsplit(['\\', '/']).next().is_some_and(|name| {
                !name.is_empty() && !wcleaner_core::is_protected_user_document_name(name)
            });
    }
    selected
}

pub(super) fn selected_at(mask: &Signal<Vec<bool>>, index: usize) -> bool {
    mask.with(|items| items.get(index).copied().unwrap_or(false))
}

pub(super) fn marker(checked: bool, available: bool) -> View {
    let c = colors();
    let marker = row()
        .size(20., 20.)
        .rounded(5.)
        .shrink_0()
        .items_center()
        .justify_center();
    if !available {
        marker.child(icon("lock-keyhole", c.caution, 16.))
    } else if checked {
        marker
            .bg(rgb(c.accent))
            .child(icon("check", c.on_accent(), 15.))
    } else {
        marker.border_1().border_color(rgb(c.muted))
    }
}

fn file_tile(index: usize, diameter: f32) -> View {
    let glyph = ["file-code", "file-box", "file-text", "file-cog"][index % 4];
    glyph_tile(glyph, index, diameter)
}

pub(crate) fn file_icon(index: usize) -> View {
    file_tile(index, 36.)
}

pub(super) fn selection_row(label: String) -> View {
    let c = colors();
    button()
        .flex_row()
        .items_center()
        .justify_start()
        .gap(space::PANEL)
        .py(space::GROUP)
        .px(space::TIGHT)
        .border(0.)
        .rounded(8.)
        .bg(rgb(c.canvas))
        .hover(move |s| s.bg(rgb(c.hover)))
        .focus(move |s| s.outline(2., rgb(c.accent)).outline_offset(-2.))
        .accessible_label(label)
        .disabled_style(|s| s.opacity(0.9))
}

pub(crate) fn sector_card(plot: View, legend: View) -> View {
    card()
        .w(496.)
        .max_w_percent(100.)
        .when_container(panoramic(), |s| s.w_percent(32.).min_w(496.).max_w(704.))
        .min_w(0.)
        .shrink_0()
        .min_h(556.)
        .items_center()
        .pt(space::GROUP)
        .pb(space::SECTION)
        .px(space::SECTION)
        .bg(rgb(colors().sidebar))
        .when_container(narrow(1072.), |s| s.w_full().min_h(0.).px(space::GROUP))
        .child(
            plot.max_w(448.)
                .when_container(panoramic(), |s| s.max_w(656.))
                .when_container(Query::new().max_h(784.), |s| s.max_w(300.))
                .when_container(Query::new().max_h(684.), |s| s.max_w(248.)),
        )
        .child(legend)
}

fn panoramic() -> Query {
    Query::new().min_w(scaled_font(2048.).max(2048.))
}

/// On a wide display use the third pane for selection and actions, not
/// whitespace between filenames and sizes. The same controls return below
/// the results when larger type or a smaller viewport needs that width.
pub(crate) fn sweep_workspace(platter: View, details: View, actions: View) -> View {
    let medium = Query::new()
        .min_w(scaled_font(864.).max(864.))
        .max_w(scaled_font(1072.));
    let short = Query::new().max_h(784.);
    stack()
        .id("sweep-workspace")
        .when_container(short, |s| s.gap(space::PANEL))
        .when_container(panoramic(), |s| s.flex_row().items_start())
        .child(
            split()
                .when_container(medium, |s| s.flex_row())
                .when_container(panoramic(), |s| s.grow().flex_basis(0.))
                .child(
                    platter
                        .when_container(medium, |s| s.w_percent(40.))
                        .when_container(short, |s| s.min_h(0.)),
                )
                .child(details.when_container(medium, |s| s.grow().flex_basis(0.))),
        )
        .child(actions)
}

pub(crate) fn cleanup_footer(body: View, actions: View) -> View {
    card()
        .min_h(102.)
        .flex_row()
        .items_center()
        .px(space::PAGE)
        .py(space::PANEL)
        .gap(space::PANEL)
        .when_container(narrow(864.), |s| s.flex_col().items_start().p(space::PANEL))
        .when_container(panoramic(), |s| {
            s.flex_col()
                .items_start()
                .shrink_0()
                .w_percent(20.)
                .min_w(scaled_font(320.).max(320.))
                .max_w(scaled_font(428.).max(428.))
                .p(space::SECTION)
        })
        .child(
            body.when_container(narrow(864.), |s| s.w_full())
                .when_container(panoramic(), |s| s.w_full()),
        )
        .child(
            actions
                .when_container(narrow(864.), |s| s.w_full())
                .when_container(panoramic(), |s| s.w_full()),
        )
}

fn file_row(
    index: usize,
    file: &wcleaner_scanner::FileCandidate,
    allowed: bool,
    selected: Signal<Vec<bool>>,
    toggle: Rc<dyn Fn(usize)>,
    language: &str,
) -> View {
    let c = colors();
    let name = file
        .path
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(&file.path)
        .to_owned();
    let caption = if allowed {
        copy(language, "Temporary file", "Temporäre Datei")
    } else if file.assessment.disposition == CandidateDisposition::ManualReview {
        copy(language, "Review only", "Nur prüfen")
    } else {
        copy(language, "Excluded", "Ausgeschlossen")
    };
    let bytes = size(file.reclaimable_bytes);
    let detail = format!(
        "{caption}   ·   {} {}",
        size(file.logical_bytes),
        copy(language, "logical", "logisch")
    );
    let state = selected.clone();
    let mark = switch(
        move || allowed && selected_at(&state, index),
        move |checked, _| marker(checked, allowed),
    );
    let tile = if allowed {
        file_tile(index, 42.)
    } else {
        glyph_tile("lock-keyhole", index, 42.).bg(rgb(c.caution_soft))
    };
    let check = selection_row(format!("{} · {detail} · {bytes}", file.path))
        .min_h(87.)
        .grow()
        .flex_basis(0.)
        .min_w(0.)
        .role(zgx::semantics::Role::CheckBox)
        .checked_when(move || allowed && selected_at(&selected, index))
        .disabled(!allowed)
        .on_click(move || toggle(index))
        .child(mark)
        .child(tile.when_container(narrow(580.), |s| s.hidden()))
        .child(
            identity()
                .min_w(0.)
                .child(title(name).text_size(scaled_font(15.)).truncate())
                .child(note(detail).text_color(rgb(if allowed { c.muted } else { c.caution }))),
        )
        .child(
            note(
                file.path
                    .rsplit_once(['/', '\\'])
                    .map_or("", |(parent, _)| parent)
                    .to_owned(),
            )
            .hidden()
            .when_container(panoramic(), |s| s.flex().grow().flex_basis(0.).min_w(0.))
            .truncate(),
        )
        .child(title(bytes).text_size(scaled_font(14.)).shrink_0());
    let path = file.path.clone();
    let description = format!("{}: {path}", copy(language, "File location", "Speicherort"));
    // Disclosure and selection are sibling controls. Inspecting a path must
    // not toggle the file or consent to deletion.
    component(move |cx| {
        let visible = cx.state(false);
        let watch = visible.clone();
        let arrow = visible.clone();
        let expand = visible.clone();
        column()
            .w_full()
            .child(
                row()
                    .w_full()
                    .items_center()
                    .gap(space::TIGHT)
                    .child(check)
                    .child(
                        button()
                            .size(28., 36.)
                            .p(0.)
                            .border(0.)
                            .rounded(6.)
                            .items_center()
                            .justify_center()
                            .bg(rgb(c.canvas))
                            .hover(move |s| s.bg(rgb(c.hover)))
                            .focus(move |s| s.outline(2., rgb(c.accent)).outline_offset(-2.))
                            .accessible_label(description)
                            .expanded_when(move || watch.get())
                            .on_click(move || {
                                expand.update(|v| *v = !*v);
                            })
                            .child(switch(
                                move || arrow.get(),
                                move |open, _| {
                                    icon(
                                        if open {
                                            "chevron-down"
                                        } else {
                                            "chevron-right"
                                        },
                                        c.muted,
                                        16.,
                                    )
                                },
                            )),
                    ),
            )
            .child(
                mono(path, 12., c.secondary)
                    .w_full()
                    .text_wrap(true)
                    .p(space::GROUP)
                    .reactive_style(move || {
                        if visible.get() {
                            Styles::new().flex()
                        } else {
                            Styles::new().hidden()
                        }
                    }),
            )
            .child(line())
    })
}

fn scan_breakdown(inventory: &JunkInventory, language: &str) -> View {
    let c = colors();
    let bytes = scan_bytes(inventory);
    let count = inventory.automatic_targets.len();
    column()
        .w_full()
        .grow()
        .justify_center()
        .gap(space::RELATED)
        .px(space::RELATED)
        .child(
            cluster()
                .w_full()
                .child(icon("hard-drive", c.secondary, 17.))
                .child(
                    title(copy(language, "Temporary files", "Temporäre Dateien"))
                        .text_size(scaled_font(14.)),
                )
                .child(div().grow())
                .child(note(format!(
                    "{count} {}",
                    copy(language, "eligible", "freigebbar")
                ))),
        )
        .child(
            distribution(&[
                (bytes.retained, c.muted),
                (bytes.review, c.caution),
                (bytes.eligible, c.accent),
            ])
            .h(7.),
        )
        .child(
            cluster()
                .w_full()
                .justify_between()
                .child(note(format!(
                    "{} {}",
                    size(bytes.retained),
                    copy(language, "retained", "behalten")
                )))
                .child(note(format!(
                    "{} {}",
                    size(bytes.review),
                    copy(language, "review only", "nur prüfen")
                )))
                .child(note(format!(
                    "{} {}",
                    size(inventory.eligible_bytes),
                    copy(language, "eligible", "freigebbar")
                ))),
        )
}

pub(crate) fn junk_header_tools(exec: &Option<Rc<DesktopExec>>, language: &str) -> View {
    let c = colors();
    // The host scans configured temp roots, not a selected whole drive.
    let roots = crate::default_junk_scan_roots();
    let tooltip = roots
        .iter()
        .map(|path| path.display().to_string())
        .collect::<Vec<_>>()
        .join("\n");
    let exec_for_click = exec.clone();
    let click_language = language.to_owned();
    cluster()
        .gap(space::GROUP)
        .child(
            button()
                .flex_row()
                .items_center()
                .min_h(40.)
                .px(space::PANEL)
                .gap(space::RELATED)
                .border_1()
                .border_color(rgb(c.border))
                .rounded(9.)
                .bg(rgb(c.elevated))
                .hover(move |s| s.bg(rgb(c.hover)).border_color(rgb(c.strong)))
                .focus(move |s| s.outline(2., rgb(c.accent)).outline_offset(-2.))
                .accessible_label(copy(language, "Open temp folders", "Temp-Ordner öffnen"))
                .tooltip(tooltip)
                .child(icon("hard-drive", c.primary, 17.))
                .child(
                    note(copy(language, "Temp folders", "Temp-Ordner")).text_size(scaled_font(14.)),
                )
                .on_click(move || {
                    let language = click_language.as_str();
                    let roots = crate::default_junk_scan_roots();
                    let Some(root) = roots
                        .iter()
                        .find(|path| path.is_dir())
                        .or_else(|| roots.first())
                    else {
                        if let Some(exec) = &exec_for_click {
                            exec.status.set(
                                copy(
                                    language,
                                    "No temp folder is available to open.",
                                    "Kein Temp-Ordner zum Öffnen verfügbar.",
                                )
                                .into(),
                            );
                        }
                        return;
                    };
                    match std::process::Command::new("explorer.exe").arg(root).spawn() {
                        Ok(_) => {
                            if let Some(exec) = &exec_for_click {
                                exec.status.set(format!(
                                    "{}: {}",
                                    copy(language, "Opened temp folder", "Temp-Ordner geöffnet"),
                                    root.display()
                                ));
                            }
                        }
                        Err(error) => {
                            if let Some(exec) = &exec_for_click {
                                exec.status.set(format!(
                                    "{}: {error}",
                                    copy(
                                        language,
                                        "Could not open temp folder",
                                        "Temp-Ordner konnte nicht geöffnet werden"
                                    )
                                ));
                            }
                        }
                    }
                }),
        )
        .child(refresh_control(
            exec,
            language,
            copy(language, "Scan again", "Erneut scannen"),
        ))
}

pub(super) fn file_results(rows: Vec<View>, language: &str, search: &str) -> View {
    if rows.is_empty() {
        return records(rows, search, language);
    }
    component(move |cx| {
        scroll(cx.state(0.))
            .id("cleanup-results")
            .w_full()
            .h(440.)
            .when_container(Query::new().max_h(784.), |s| s.h(300.))
            .when_container(Query::new().max_h(684.), |s| s.h(232.))
            .when_container(panoramic().min_h(920.), |s| s.h(656.))
            .when_container(panoramic().min_h(1176.), |s| s.h(912.))
            .when_container(panoramic().min_h(1344.), |s| s.h(1072.))
            .scrollbar(true)
            .scrollbar_style(crate::precision::rail())
            .child(column().w_full().shrink_0().children_vec(rows))
    })
}

pub(crate) fn junk_files_list(
    inventory: Rc<JunkInventory>,
    search: &str,
    exec: Option<Rc<DesktopExec>>,
    _armed_clean: Signal<Option<String>>,
    language: &str,
    offset: Signal<f32>,
) -> View {
    let search = search.to_owned();
    let language = language.to_owned();
    component(move |cx| {
        let c = colors();
        let language = language.as_str();
        let mask = Rc::new(junk_selection(&inventory, &search));
        let selected = exec
            .as_ref()
            .map(|worker| worker.cleanup.selection.clone())
            .unwrap_or_else(|| cx.state(mask.as_ref().clone()));
        let eligible = mask.clone();
        let checkbox = selected.clone();
        let toggle: Rc<dyn Fn(usize)> = Rc::new(move |index| {
            if !eligible.get(index).copied().unwrap_or(false) {
                return;
            }
            checkbox.update(|items| {
                if let Some(checked) = items.get_mut(index) {
                    *checked = !*checked;
                }
            });
        });
        let mut rows = Vec::new();
        let mut sizes = vec![0; inventory.rows.len()];
        for (index, file) in visible_files(&inventory, &search) {
            if mask[index] {
                sizes[index] = file.reclaimable_bytes;
            }
            rows.push(file_row(
                index,
                file,
                mask[index],
                selected.clone(),
                toggle.clone(),
                language,
            ));
        }
        let dial = selected.clone();
        let caption = copy(language, "Reclaimable", "Freigebbar").to_owned();
        let chart = instrument(656., move |diameter| {
            crate::motion::platter(
                diameter,
                sizes.clone(),
                dial.clone(),
                &caption,
                Some(toggle.clone()),
            )
        });
        let platter = sector_card(chart, scan_breakdown(&inventory, language));
        let mut files = split_body()
            .child(
                cluster()
                    .w_full()
                    .min_h(58.)
                    .child(headline(
                        copy(language, "Scan results", "Scanergebnisse"),
                        21.,
                    ))
                    .child(count_badge(rows.len()))
                    .child(div().grow())
                    .child(note(copy(language, "Largest first", "Größte zuerst")).font_weight(500))
                    .child(icon("arrow-down-wide-narrow", c.secondary, 16.)),
            )
            .child(line());
        if inventory.truncated || inventory.issue_count > 0 {
            let suffix = if inventory.truncated {
                copy(language, " · Scan truncated", " · Scan gekürzt")
            } else {
                ""
            };
            files = files.child(
                note(format!(
                    "{}: {}{suffix}",
                    copy(
                        language,
                        "Partial scan · issues",
                        "Unvollständiger Scan · Probleme"
                    ),
                    inventory.issue_count
                ))
                .text_color(rgb(c.caution)),
            );
        }
        if inventory.rows.len() > rows.len() {
            files = files.child(note(format!(
                "{}/{} · {}",
                rows.len(),
                inventory.rows.len(),
                copy(
                    language,
                    "Only visible results can be selected.",
                    "Nur angezeigte Ergebnisse sind auswählbar."
                )
            )));
        }
        if exec.is_none() {
            files = files.child(note(tr(language, "status.worker-offline")));
        }
        files = files.child(file_results(rows, language, &search)).child(
            notice(
                "shield-check",
                c.safe,
                format!(
                    "{} · {} {}",
                    copy(
                        language,
                        "Documents, media and archives are excluded.",
                        "Dokumente, Medien und Archive sind ausgeschlossen."
                    ),
                    inventory.protected_documents_excluded,
                    copy(language, "protected", "geschützt")
                ),
            )
            .min_h(58.),
        );
        let summary = selected.clone();
        let suffix = copy(language, "files selected", "Dateien ausgewählt").to_owned();
        let none = selected.clone();
        let clear = selected.clone();
        let controls = cleanup_footer(
            identity()
                .child(
                    text_signal(move || {
                        format!(
                            "{} {suffix}",
                            summary.with(|v| v.iter().filter(|v| **v).count())
                        )
                    })
                    .text_color(rgb(c.primary))
                    .text_size(scaled_font(18.))
                    .font_weight(600),
                )
                .child(
                    note(copy(
                        language,
                        "Review the cleanup plan before anything is removed.",
                        "Prüfen Sie den Plan, bevor Dateien entfernt werden.",
                    ))
                    .text_size(scaled_font(14.)),
                ),
            cluster()
                .gap(space::PANEL)
                .when_container(panoramic(), |s| s.flex_col().items_stretch())
                .child(
                    action(copy(language, "Clear selection", "Auswahl löschen"))
                        .id("junk-clear")
                        .min_h(44.)
                        .bg(rgb(c.surface))
                        .disabled_when(move || none.with(|v| !v.iter().any(|v| *v)))
                        .on_click(move || {
                            clear.update(|v| v.fill(false));
                        }),
                )
                .child(crate::precision_cleanup::review_button(
                    exec.clone(),
                    inventory.clone(),
                    selected,
                    language,
                )),
        );
        page(
            copy(language, "Junk Files", "Junk-Dateien"),
            copy(
                language,
                "Review temporary files before cleaning your drive.",
                "Prüfen Sie temporäre Dateien vor der Bereinigung.",
            ),
            Some(junk_header_tools(&exec, language)),
            offset,
            sweep_workspace(platter, files, controls),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn candidate(scan: &mut JunkInventory, path: &str) {
        scan.rows.push(wcleaner_scanner::FileCandidate {
            path: path.into(),
            logical_bytes: 1,
            reclaimable_bytes: 1,
            is_directory: false,
            is_link: false,
            assessment: wcleaner_core::CandidateAssessment {
                disposition: CandidateDisposition::Candidate,
                reasons: vec![],
            },
            modified_unix_seconds: None,
        });
        scan.automatic_targets
            .insert(0, wcleaner_core::CleanupTarget::File { path: path.into() });
    }

    #[test]
    fn selection_never_depends_on_target_sort_or_includes_hidden_ambiguities() {
        let mut scan = JunkInventory::default();
        for path in [
            r"C:\Temp\OK.tmp",
            r"C:\Temp\other.tmp",
            r"C:\Temp\wrong.tmp",
            "C:/Temp/wrong.TMP",
            r"C:\temp\important.docx",
            r"C:\Temp\manual.tmp",
            r"C:\Temp\link.tmp",
            r"C:\Temp\folder.tmp",
            r"C:\Temp\unlisted.tmp",
        ] {
            candidate(&mut scan, path);
        }
        scan.rows[5].assessment.disposition = CandidateDisposition::ManualReview;
        scan.rows[6].is_link = true;
        scan.rows[7].is_directory = true;
        scan.automatic_targets.remove(0);
        assert_eq!(
            junk_selection(&scan, ""),
            vec![true, true, false, false, false, false, false, false, false]
        );
        assert_eq!(
            junk_selection(&scan, "ok."),
            vec![true, false, false, false, false, false, false, false, false]
        );
        // The duplicate with forward slashes isn't visible under this filter.
        assert!(!junk_selection(&scan, r"\wrong")[2]);
    }

    #[test]
    fn selection_cap_is_applied_to_matching_rows_and_preserves_inventory_indices() {
        let mut scan = JunkInventory::default();
        for n in 0..=RESULT_LIMIT {
            candidate(&mut scan, &format!(r"C:\Temp\file{n}.tmp"));
        }
        let all = junk_selection(&scan, "");
        assert_eq!(all.len(), RESULT_LIMIT + 1);
        assert!(all[..RESULT_LIMIT].iter().all(|checked| *checked));
        assert!(!all[RESULT_LIMIT]);
        assert!(junk_selection(&scan, &format!("file{RESULT_LIMIT}."))[RESULT_LIMIT]);
    }

    #[test]
    fn manual_bytes_are_never_counted_as_automatic() {
        let mut scan = JunkInventory::default();
        for disposition in [
            CandidateDisposition::Candidate,
            CandidateDisposition::ManualReview,
        ] {
            scan.rows.push(wcleaner_scanner::FileCandidate {
                path: "test.tmp".into(),
                logical_bytes: 12,
                reclaimable_bytes: 8,
                is_directory: false,
                is_link: false,
                assessment: wcleaner_core::CandidateAssessment {
                    disposition,
                    reasons: vec![],
                },
                modified_unix_seconds: None,
            });
        }
        scan.eligible_bytes = 8;
        scan.retained_bytes = 52;
        assert_eq!(
            scan_bytes(&scan),
            ScanBytes {
                retained: 60,
                review: 8,
                eligible: 8
            }
        );
    }
}
