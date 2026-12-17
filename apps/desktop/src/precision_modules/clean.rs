use super::*;
use crate::precision::{PatternMode, caption, pattern, threshold};
use wcleaner_core::CandidateDisposition;
use zgx::image::ImageData;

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

fn storage_band(bytes: ScanBytes) -> View {
    // One fixed-resolution texture instead of thousands of widget nodes.
    // Empty inventories paint no reclaimed data. The legend carries the
    // numbers for assistive tech and for people who turn off dithering.
    const WIDTH: usize = 1120;
    const HEIGHT: usize = 160;
    let c = colors();
    let pattern = pattern();
    let total = bytes.retained as f64 + bytes.review as f64 + bytes.eligible as f64;
    let mut pixels = vec![0u8; WIDTH * HEIGHT * 4];
    if total > 0. {
        let solid = c.contrast() || pattern.mode == PatternMode::Off;
        let intensity = f32::from(pattern.intensity) / 100.;
        for x in (0..WIDTH).step_by(4) {
            let depth = (x as f64 + 2.) * total / WIDTH as f64;
            let ink = if depth < bytes.retained as f64 {
                c.accent
            } else if depth < bytes.retained as f64 + bytes.review as f64 {
                c.caution
            } else {
                c.danger
            };
            for y in (52..HEIGHT).step_by(4) {
                let density = 1. - intensity * (0.24 + 0.5 * (y - 52) as f32 / 108.);
                let cut = if solid {
                    0
                } else if threshold(pattern.mode, x / 4, y / 4) < density {
                    1
                } else {
                    3
                };
                let rgba = [(ink >> 16) as u8, (ink >> 8) as u8, ink as u8, 255];
                for dy in 0..4 {
                    for dx in 0..4 {
                        if dx < cut && dy < cut {
                            continue;
                        }
                        let index = 4 * ((y + dy) * WIDTH + x + dx);
                        pixels[index..index + 4].copy_from_slice(&rgba);
                    }
                }
            }
        }
    }
    let image_data =
        ImageData::new(WIDTH as u32, HEIGHT as u32, pixels).expect("fixed storage map dimensions");
    div()
        .w_full()
        .h(HEIGHT as f32)
        .rounded(space::RELATED)
        .border_1()
        .border_color(rgb(c.border))
        .overflow_hidden()
        .bg(rgb(c.canvas))
        .child(
            image("", Arc::new(image_data))
                .w_full()
                .h_full()
                .object_fit(ObjectFit::Fill)
                .accessible_hidden()
                .pointer_events(false),
        )
}

fn chart(inventory: &JunkInventory, language: &str) -> View {
    let c = colors();
    let bytes = scan_bytes(inventory);
    let mut legend = row().flex_wrap().gap(space::PANEL);
    for (color, caption, bytes) in [
        (
            c.accent,
            copy(language, "Other temp bytes", "Sonstige Temp-Daten"),
            bytes.retained,
        ),
        (
            c.caution,
            copy(language, "Review only", "Nur prüfen"),
            bytes.review,
        ),
        (
            c.danger,
            copy(language, "Eligible", "Freigebbar"),
            bytes.eligible,
        ),
    ] {
        legend = legend.child(
            row()
                .items_center()
                .gap(space::RELATED)
                .child(div().size(12., 12.).bg(rgb(color)))
                .child(note(format!("{caption} ({})", size(bytes)))),
        );
    }
    let count = inventory.automatic_targets.len();
    card()
        .p(space::PANEL)
        .gap(space::GROUP)
        .child(
            cluster()
                .justify_between()
                .child(
                    cluster()
                        .child(
                            title(copy(language, "Temp Storage Map", "Temporäre Dateien"))
                                .font_weight(600),
                        )
                        .child(badge(
                            if c.contrast() {
                                copy(language, "Off", "Aus")
                            } else {
                                pattern().mode.label()
                            },
                            c.accent,
                            c.accent_soft,
                        )),
                )
                .child(mono(
                    format!(
                        "{} · {count} {}",
                        size(bytes.eligible),
                        copy(language, "eligible files", "freigebbare Dateien")
                    ),
                    11.,
                    c.secondary,
                )),
        )
        .child(storage_band(bytes))
        .child(legend)
}

fn summary(inventory: &JunkInventory, language: &str) -> View {
    let c = colors();
    let manual = inventory
        .rows
        .iter()
        .filter(|row| row.assessment.disposition == CandidateDisposition::ManualReview)
        .count();
    let mut cards = grid(4);
    let fields = [
        (
            copy(language, "Reclaimable", "Freigebbar"),
            size(inventory.eligible_bytes),
            c.danger,
        ),
        (
            copy(language, "Review only", "Nur prüfen"),
            manual.to_string(),
            c.secondary,
        ),
        (
            copy(language, "Protected skips", "Geschützt"),
            inventory.protected_documents_excluded.to_string(),
            c.caution,
        ),
        (
            copy(language, "Execution mode", "Ausführung"),
            copy(
                language,
                "Two-click · Journaled",
                "Zwei Klicks · Protokolliert",
            )
            .into(),
            c.primary,
        ),
    ];
    for (index, (key, value, ink)) in fields.into_iter().enumerate() {
        let mut cell = card()
            .relative()
            .p(space::PANEL)
            .gap(space::RELATED)
            .min_h(92.);
        if index == 0 {
            cell = cell.child(dither(c.accent));
        }
        cell = cell
            .child(caption(key))
            .child(mono(value, if index == 3 { 14. } else { 18. }, ink).font_weight(600));
        if index == 0 {
            let bytes = scan_bytes(inventory);
            let total = bytes.eligible as f64 + bytes.review as f64 + bytes.retained as f64;
            let percentage = if total > 0. {
                bytes.eligible as f64 / total * 100.
            } else {
                0.
            };
            cell = cell.child(
                div()
                    .w_full()
                    .h(space::TIGHT)
                    .bg(rgb(c.border))
                    .rounded(space::TIGHT)
                    .child(
                        div()
                            .w_percent(percentage as f32)
                            .h_full()
                            .bg(rgb(ink))
                            .rounded(space::TIGHT),
                    ),
            );
        }
        cards = cards.child(cell);
    }
    cards
}

pub(crate) fn junk_files_list(
    inventory: Rc<JunkInventory>,
    search: &str,
    exec: Option<Rc<DesktopExec>>,
    armed_clean: Signal<Option<String>>,
    language: &str,
    offset: Signal<f32>,
) -> View {
    let c = colors();
    let mut rows = Vec::new();
    for candidate in inventory
        .rows
        .iter()
        .filter(|candidate| search.is_empty() || candidate.path.to_lowercase().contains(search))
        .take(200)
    {
        let status = match candidate.assessment.disposition {
            CandidateDisposition::Candidate => {
                active_badge(copy(language, "Eligible", "Freigebbar"), true)
            }
            CandidateDisposition::ManualReview => badge(
                copy(language, "Review", "Prüfen"),
                c.caution,
                c.caution_soft,
            ),
            CandidateDisposition::Excluded => badge(
                copy(language, "Excluded", "Ausgeschlossen"),
                c.caution,
                c.caution_soft,
            ),
        };
        let logical = format!(
            "{} · {} {}",
            copy(language, "Temp file", "Temporäre Datei"),
            size(candidate.logical_bytes),
            copy(language, "logical", "logisch")
        );
        rows.push(
            item()
                .child(
                    identity()
                        .child(mono(candidate.path.clone(), 12., c.primary))
                        .child(note(logical)),
                )
                .child(cluster().child(status).child(
                    mono(size(candidate.reclaimable_bytes), 12., c.primary).font_weight(600),
                )),
        );
    }
    let count = inventory.automatic_targets.len();
    let count_text = count.to_string();
    let cleaning = trf(language, "junk.cleaning", &[&count_text]);
    let clean_label = format!(
        "{} ({})",
        copy(language, "Clean Eligible", "Freigebbare bereinigen"),
        size(inventory.eligible_bytes)
    );
    let scan = inventory.clone();
    let clean = guarded_control(
        &exec,
        &armed_clean,
        format!("junk:{}", inventory.target_seed),
        [
            clean_label,
            trf(language, "junk.confirm-cleanup", &[&count_text]),
        ],
        count != 0 && !inventory.target_seed.is_empty(),
        |label, armed| {
            if armed {
                confirm(label, true)
            } else {
                control(&label, true)
                    .child(icon("trash-2", c.on_accent(), 16.))
                    .child(text(label).text_size(scaled_font(12.)))
            }
        },
        move |exec| {
            let seed = scan.target_seed.clone();
            let targets = scan.automatic_targets.clone();
            spawn_autoruns_operation(exec, cleaning.clone(), move || {
                execute_junk_cleanup(targets, seed)
            });
        },
    )
    .id("junk-clean");
    let mut body = stack();
    if !search.is_empty() || count > rows.len() {
        body = body.child(note(copy(language,
            "Cleanup covers all eligible files in this scan, including those outside this view.",
            "Die Bereinigung umfasst alle freigebbaren Dateien dieses Scans, auch außerhalb dieser Ansicht."))
            .text_color(rgb(c.caution)));
    }
    if inventory.truncated || inventory.issue_count > 0 {
        let incomplete = if inventory.truncated {
            copy(language, " · Scan truncated", " · Scan gekürzt")
        } else {
            ""
        };
        body = body.child(
            note(format!(
                "{}: {}{incomplete}",
                copy(
                    language,
                    "Partial map · scan issues",
                    "Teilansicht · Scanprobleme"
                ),
                inventory.issue_count
            ))
            .text_color(rgb(c.caution)),
        );
    }
    if exec.is_none() {
        body = body.child(note(tr(language, "status.worker-offline")));
    }
    let summary_line = format!(
        "{} · {}/{} {}",
        copy(
            language,
            "Temp scan · Protected documents, media and archives excluded",
            "Temp-Scan · Geschützte Dokumente, Medien und Archive ausgenommen"
        ),
        rows.len(),
        inventory.rows.len(),
        copy(language, "shown", "sichtbar")
    );
    body = body
        .child(chart(&inventory, language))
        .child(summary(&inventory, language))
        .child(records(rows, search, language));
    page(
        copy(language, "Junk Files", "Junk-Dateien"),
        summary_line,
        Some(clean),
        offset,
        body,
    )
}

fn category_key(entry: &BrowserPrivacyRow, revision: u64) -> String {
    format!(
        "precision:{revision}:privacy:{:?}",
        (
            &entry.browser,
            &entry.profile_id,
            entry.category,
            &entry.path
        )
    )
}

fn cleanable(entry: &BrowserPrivacyRow) -> bool {
    !entry.browser_running && entry.entries > 0
}

// The native worker approves and journals exactly one profile/category at
// a time. Keep selection single and visible; never synthesize a bulk scope.
pub(crate) fn browser_privacy_list(
    rows: Rc<Vec<BrowserPrivacyRow>>,
    search: &str,
    exec: Option<Rc<DesktopExec>>,
    armed_clean: Signal<Option<String>>,
    language: &str,
    offset: Signal<f32>,
) -> View {
    let c = colors();
    let revision = exec
        .as_ref()
        .map_or(0, |worker| worker.data.with_untracked(|data| data.revision));
    let mut items = Vec::new();
    let mut selected = None;
    for entry in rows
        .iter()
        .filter(|entry| {
            search.is_empty()
                || entry.browser.to_lowercase().contains(search)
                || entry.profile_id.to_lowercase().contains(search)
                || entry.category.to_lowercase().contains(search)
                || entry.path.to_lowercase().contains(search)
        })
        .take(200)
    {
        let key = category_key(entry, revision);
        let enabled = exec.is_some() && cleanable(entry);
        let checked =
            enabled && armed_clean.with_untracked(|current| current.as_deref() == Some(&key));
        if checked {
            selected = Some(entry.clone());
        }
        let mut marker = row()
            .size(16., 16.)
            .items_center()
            .justify_center()
            .rounded(space::TIGHT)
            .border_1()
            .border_color(rgb(if checked { c.accent } else { c.strong }))
            .bg(rgb(if checked { c.accent } else { c.elevated }));
        if checked {
            marker = marker.child(icon("check", c.on_accent(), 12.));
        }
        let selection = armed_clean.clone();
        let label = format!("{} · {}", entry.browser, entry.profile_id);
        let detail = format!(
            "{} · {} {} · {}",
            entry.category,
            entry.entries,
            if entry.entries == 1 {
                copy(language, "entry", "Eintrag")
            } else {
                copy(language, "entries", "Einträge")
            },
            tr(
                language,
                if entry.browser_running {
                    "browser.running-blocked"
                } else {
                    "browser.not-running"
                }
            )
        );
        let select = button()
            .w_full()
            .items_center()
            .flex_row()
            .gap(space::GROUP)
            .py(space::GROUP)
            .px(space::PANEL)
            .rounded(0.)
            .border(0.)
            .bg(rgb(if checked { c.accent_soft } else { c.surface }))
            .hover(move |s| s.bg(rgb(c.hover)))
            .focus(move |s| s.outline(2., rgb(c.accent)).outline_offset(-2.))
            .accessible_label(format!("{label} · {detail} · {}", entry.path))
            .checked_when(move || checked)
            .disabled(!enabled)
            .disabled_style(|s| s.opacity(0.8))
            .child(marker.shrink_0())
            .child(
                column()
                    .grow()
                    .min_w(0.)
                    .gap(space::TIGHT)
                    .child(title(label))
                    .child(note(detail))
                    .child(if checked {
                        mono(entry.path.clone(), 11., c.secondary).text_wrap(true)
                    } else {
                        div().hidden()
                    }),
            )
            .child(
                mono(size(entry.reclaimable_bytes), 12., c.primary)
                    .shrink_0()
                    .text_wrap(false),
            )
            .on_click(move || {
                if enabled {
                    selection.set((!checked).then(|| key.clone()));
                }
            });
        items.push(select.tooltip(entry.path.clone()));
    }
    let clean = if let (Some(worker), Some(entry)) = (exec, selected) {
        let label = format!(
            "{} ({})",
            tr(language, "browser.confirm-cleanup"),
            size(entry.reclaimable_bytes)
        );
        let key = category_key(&entry, revision);
        primary(label).on_click(move || {
            if !cleanable(&entry)
                || worker.running.with_untracked(|busy| *busy)
                || worker.data.with_untracked(|data| data.revision != revision)
                || !armed_clean.with_untracked(|active| active.as_deref() == Some(&key))
            {
                return;
            }
            armed_clean.set(None);
            let target = entry.clone();
            spawn_autoruns_operation(
                &worker,
                format!(
                    "Cleaning {} {} for {}...",
                    target.browser, target.category, target.profile_id
                ),
                move || {
                    execute_browser_privacy_cleanup(
                        target.browser,
                        target.profile_id,
                        target.category.into(),
                    )
                },
            );
        })
    } else {
        primary(copy(language, "Clean Selected", "Auswahl bereinigen")).disabled(true)
    };
    page(
        copy(language, "Browser Privacy Cleaner", "Browser-Bereinigung"),
        copy(
            language,
            "Select one category per cleanup. Close the browser first.",
            "Pro Bereinigung eine Kategorie auswählen. Browser vorher schließen.",
        ),
        Some(clean),
        offset,
        records(items, search, language),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn privacy_selection_separates_profiles_generations_and_paths() {
        let mut row = BrowserPrivacyRow {
            browser: "Firefox".into(),
            profile_id: "a".into(),
            category: "cookies",
            path: "p".into(),
            entries: 1,
            reclaimable_bytes: 31,
            browser_running: false,
        };
        let key = category_key(&row, 1);
        assert!(cleanable(&row));
        assert_ne!(key, category_key(&row, 2));
        row.profile_id = "b".into();
        assert_ne!(key, category_key(&row, 1));
        row.profile_id = "a".into();
        row.path = "q".into();
        assert_ne!(key, category_key(&row, 1));
        row.entries = 0;
        assert!(!cleanable(&row));
        row.entries = 1;
        row.browser_running = true;
        assert!(!cleanable(&row));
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
