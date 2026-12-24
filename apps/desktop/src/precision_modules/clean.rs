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
            wcleaner_core::CleanupTarget::JunkFile { path, .. } => Some(path.as_str()),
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

/// Why the list may be incomplete, in words.
fn scan_gaps(issues: usize, truncated: bool, language: &str) -> String {
    let mut parts = Vec::new();
    if issues == 1 {
        parts.push(
            copy(
                language,
                "1 item couldn't be read.",
                "1 Element konnte nicht gelesen werden.",
            )
            .to_owned(),
        );
    } else if issues > 1 {
        parts.push(format!(
            "{issues} {}",
            copy(
                language,
                "items couldn't be read.",
                "Elemente konnten nicht gelesen werden."
            )
        ));
    }
    if truncated {
        parts.push(
            copy(
                language,
                "The scan reached its limit, so there may be more.",
                "Der Scan hat sein Limit erreicht, es kann weitere geben.",
            )
            .to_owned(),
        );
    }
    parts.join(" ")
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

/// A marker that shows when it was just set, but not when a row comes into view.
pub(super) fn fresh_marker(available: bool) -> impl FnMut(bool, &mut Context) -> View {
    let mut mounted = false;
    move |checked, _| {
        let mark = marker(checked, available);
        if std::mem::replace(&mut mounted, true) && checked {
            crate::motion::pop(mark)
        } else {
            mark
        }
    }
}

/// What a file is, by its extension only. It picks a color and a heading; it
/// never decides whether the file may be cleaned.
pub(crate) fn file_kind(path: &str) -> usize {
    let name = path.rsplit(['/', '\\']).next().unwrap_or(path);
    let extension = name
        .rsplit_once('.')
        .map_or("", |(_, extension)| extension)
        .to_ascii_lowercase();
    match extension.as_str() {
        "dmp" | "mdmp" | "hdmp" | "wer" => 1,
        "msi" | "msp" | "msix" | "exe" | "cab" => 2,
        "log" | "etl" | "trace" => 3,
        _ => 0,
    }
}

pub(crate) fn kind_name(kind: usize, language: &str) -> &'static str {
    match kind {
        1 => copy(language, "Crash dumps", "Absturzabbilder"),
        2 => copy(language, "Installers", "Installationsdateien"),
        3 => copy(language, "Logs", "Protokolle"),
        _ => copy(language, "Temporary files", "Temporäre Dateien"),
    }
}

pub(crate) fn kind_dot(kind: usize) -> View {
    div()
        .size(10., 10.)
        .rounded(5.)
        .shrink_0()
        .bg(rgb(crate::motion::kind_color(kind)))
        .accessible_hidden()
}

/// A heading for the files of one kind: its color, name and total.
pub(crate) fn kind_heading(kind: usize, count: usize, bytes: u64, language: &str) -> View {
    row()
        .w_full()
        .min_h(34.)
        .items_center()
        .gap(space::RELATED)
        .px(space::TIGHT)
        .child(kind_dot(kind))
        .child(
            title(kind_name(kind, language))
                .text_size(scaled_font(13.))
                .grow()
                .min_w(0.),
        )
        .child(note(format!("{count}  ·  {}", size(bytes))))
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
        .bg(c.fill(c.panel))
        .hover(move |s| s.bg(c.fill(c.hover)))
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
        .bg(colors().fill(colors().sidebar))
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

/// The ring stays put while the list next to it scrolls. On a narrow window
/// the list moves below.
pub(crate) fn sweep_workspace(ring: View, side: View, offset: Signal<f32>) -> View {
    let c = colors();
    row()
        .id("sweep-workspace")
        .w_full()
        .h_full()
        .container()
        .child(
            row()
                .w_full()
                .h_full()
                .min_h(0.)
                .when_container(narrow(840.), |s| s.flex_col())
                .child(
                    column()
                        .grow()
                        .flex_basis(0.)
                        .min_w(0.)
                        .h_full()
                        .min_h(0.)
                        .p(space::PAGE)
                        .when_container(narrow(840.), |s| {
                            s.w_full()
                                .flex_grow(0.)
                                .h_percent(42.)
                                .flex_basis(zgx::layout::Length::Auto)
                                .p(space::GROUP)
                        })
                        .child(ring),
                )
                .child(
                    scroll(offset)
                        .id("cleanup-results")
                        .w_percent(42.)
                        .min_w(scaled_font(360.).clamp(360., 520.))
                        .max_w(720.)
                        .shrink_0()
                        .h_full()
                        .min_h(0.)
                        .border_edges(zgx::scene::Insets {
                            left: 1.,
                            ..Default::default()
                        })
                        .border_color(rgb(c.border))
                        .scrollbar(true)
                        .scrollbar_style(crate::precision::rail())
                        .when_container(narrow(840.), |s| {
                            s.w_full()
                                .min_w(0.)
                                .max_w_percent(100.)
                                .grow()
                                .flex_shrink(1.)
                                .flex_basis(0.)
                                .border_edges(zgx::scene::Insets {
                                    top: 1.,
                                    ..Default::default()
                                })
                        })
                        .child(
                            column()
                                .w_full()
                                .shrink_0()
                                .container()
                                .gap(space::PANEL)
                                .p(space::PANEL)
                                .child(side),
                        ),
                ),
        )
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
        kind_name(file_kind(&file.path), language)
    } else if file.assessment.disposition == CandidateDisposition::ManualReview {
        copy(language, "Review only", "Nur prüfen")
    } else {
        copy(language, "Excluded", "Ausgeschlossen")
    };
    let bytes = size(file.reclaimable_bytes);
    let folder = file
        .path
        .rsplit_once(['/', '\\'])
        .map_or("", |(parent, _)| parent)
        .to_owned();
    let mut detail = if allowed {
        folder
    } else {
        format!("{caption}  ·  {folder}")
    };
    if file.logical_bytes != file.reclaimable_bytes {
        detail = format!(
            "{} {}  ·  {detail}",
            size(file.logical_bytes),
            copy(language, "logical", "logisch")
        );
    }
    let state = selected.clone();
    let mark = switch(
        move || allowed && selected_at(&state, index),
        fresh_marker(allowed),
    );
    let check = selection_row(format!("{} · {caption} · {bytes}", file.path))
        .min_h(scaled_font(46.).max(52.))
        .py(space::RELATED)
        .gap(space::GROUP)
        .grow()
        .flex_basis(0.)
        .min_w(0.)
        .role(zgx::semantics::Role::CheckBox)
        .checked_when(move || allowed && selected_at(&selected, index))
        .disabled(!allowed)
        .on_click(move || toggle(index))
        .child(mark)
        .child(
            identity()
                .min_w(0.)
                .gap(2.)
                .child(title(name).text_size(scaled_font(14.)).truncate())
                .child(
                    note(detail)
                        .text_size(scaled_font(12.))
                        .text_color(rgb(if allowed { c.muted } else { c.caution }))
                        .truncate(),
                ),
        )
        .child(title(bytes).text_size(scaled_font(13.)).shrink_0());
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
                            .bg(c.fill(c.panel))
                            .hover(move |s| s.bg(c.fill(c.hover)))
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
    })
}

/// Everything the scan saw, not only what may be cleaned.
fn scan_breakdown(inventory: &JunkInventory, language: &str) -> View {
    let c = colors();
    let bytes = scan_bytes(inventory);
    column()
        .w_full()
        .gap(space::RELATED)
        .child(
            distribution(&[
                (bytes.retained, c.muted),
                (bytes.review, c.caution),
                (bytes.eligible, c.accent),
            ])
            .h(6.),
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

/// The host scans its configured temp folders, not a whole drive.
pub(crate) fn open_temp_folder(exec: &DesktopExec, language: &str) {
    let roots = crate::default_junk_scan_roots();
    let Some(root) = roots
        .iter()
        .find(|path| path.is_dir())
        .or_else(|| roots.first())
    else {
        exec.status.set(
            copy(
                language,
                "No temp folder is available to open.",
                "Kein Temp-Ordner zum Öffnen verfügbar.",
            )
            .into(),
        );
        return;
    };
    exec.status.set(
        match std::process::Command::new("explorer.exe").arg(root).spawn() {
            Ok(_) => format!(
                "{}: {}",
                copy(language, "Opened temp folder", "Temp-Ordner geöffnet"),
                root.display()
            ),
            Err(error) => format!(
                "{}: {error}",
                copy(
                    language,
                    "Could not open temp folder",
                    "Temp-Ordner konnte nicht geöffnet werden"
                )
            ),
        },
    );
}

pub(crate) fn junk_files_list(
    inventory: Rc<JunkInventory>,
    search: &str,
    exec: Option<Rc<DesktopExec>>,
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
        let kinds = inventory
            .rows
            .iter()
            .map(|file| file_kind(&file.path))
            .collect::<Vec<_>>();
        let mut groups: [(usize, u64, Vec<View>); 4] = Default::default();
        let mut sizes = vec![0; inventory.rows.len()];
        let mut shown = 0;
        for (index, file) in visible_files(&inventory, &search) {
            if mask[index] {
                sizes[index] = file.reclaimable_bytes;
            }
            shown += 1;
            let group = &mut groups[kinds[index]];
            group.0 += 1;
            group.1 = group.1.saturating_add(file.reclaimable_bytes);
            group.2.push(file_row(
                index,
                file,
                mask[index],
                selected.clone(),
                toggle.clone(),
                language,
            ));
        }
        let dial = selected.clone();
        let caption = copy(language, "Selected", "Ausgewählt").to_owned();
        let chart = fitted(560., move |diameter| {
            crate::motion::platter(
                diameter,
                sizes.clone(),
                kinds.clone(),
                dial.clone(),
                &caption,
                Some(toggle.clone()),
            )
        });
        let mut files = column()
            .w_full()
            .gap(space::PANEL)
            .child(scan_breakdown(&inventory, language));
        if inventory.truncated || inventory.issue_count > 0 {
            files = files.child(
                note(scan_gaps(
                    inventory.issue_count,
                    inventory.truncated,
                    language,
                ))
                .text_color(rgb(c.caution)),
            );
        }
        if inventory.rows.len() > shown {
            files = files.child(note(format!(
                "{shown}/{} · {}",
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
        if shown == 0 {
            files = files.child(records(Vec::new(), &search, language));
        }
        for (kind, (count, bytes, rows)) in groups.into_iter().enumerate() {
            if count > 0 {
                files = files.child(
                    column()
                        .w_full()
                        .child(kind_heading(kind, count, bytes, language))
                        .children_vec(rows),
                );
            }
        }
        files = files.child(line()).child(notice(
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
        ));
        sweep_workspace(chart, files, offset)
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
        scan.automatic_targets.insert(
            0,
            wcleaner_core::CleanupTarget::JunkFile {
                path: path.into(),
                size_bytes: 1,
                modified_unix_seconds: None,
            },
        );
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
    fn a_kind_comes_from_the_last_extension_and_defaults_to_temporary() {
        for (path, kind) in [
            (r"C:\Temp\a.tmp", 0),
            (r"C:\Temp\a.log.tmp", 0),
            (r"C:\Temp.log\noextension", 0),
            ("C:/Temp/App.DMP", 1),
            (r"C:\Temp\setup.MSI", 2),
            (r"C:\Temp\install.log", 3),
        ] {
            assert_eq!(file_kind(path), kind, "{path}");
        }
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
