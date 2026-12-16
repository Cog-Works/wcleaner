use super::*;
use crate::precision::{Pattern, PatternMode};
use wcleaner_core::settings::{KNOWN_MODULE_IDS, Theme, UiSettings, load_settings, save_settings};

fn setting(heading: impl Into<String>, body: View) -> View {
    card()
        .p(space::PANEL)
        .gap(space::GROUP)
        .child(title(heading).font_weight(600).text_size(scaled_font(14.)))
        .child(body)
}

fn save(
    status: &Signal<String>,
    success: impl Into<String>,
    change: impl FnOnce(&mut UiSettings),
) -> bool {
    // Read the latest validated settings instead of overwriting unrelated
    // preferences from an earlier render. Nothing here stores approval state.
    let mut settings = load_settings();
    let language = settings.language.clone();
    change(&mut settings);
    match save_settings(&settings) {
        Ok(()) => {
            status.set(success.into());
            true
        }
        Err(error) => {
            status.set(trf(&language, "status.save-error", &[&error.to_string()]));
            false
        }
    }
}

fn value_control(
    label: String,
    initial: f32,
    range: std::ops::RangeInclusive<f32>,
    enabled: bool,
    language: &str,
    mut save_value: impl FnMut(u8) + 'static,
) -> View {
    let apply = copy(language, "Apply", "Übernehmen").to_owned();
    // Keep drag updates local. Rebuilding the live shell on every pointer
    // movement would unmount the slider before the gesture finished.
    component(move |cx| {
        let value = cx.state(initial);
        let displayed = value.clone();
        let changed = value.clone();
        let c = colors();
        column()
            .w_full()
            .gap(space::RELATED)
            .child(
                cluster()
                    .justify_between()
                    .child(
                        title(label.clone())
                            .text_size(scaled_font(14.))
                            .font_weight(600),
                    )
                    .child(
                        text_signal(move || format!("{:.0}%", displayed.get()))
                            .text_color(rgb(c.secondary))
                            .text_size(scaled_font(12.))
                            .font_family(FontFamily::Monospace),
                    ),
            )
            .child(
                row()
                    .w_full()
                    .items_center()
                    .gap(space::GROUP)
                    .child(
                        slider(label, value.clone(), range)
                            .grow()
                            .min_w(0.)
                            .h(28.)
                            .text_color(rgb(c.accent))
                            .disabled(!enabled),
                    )
                    .child(
                        action(apply)
                            .disabled_when(move || {
                                !enabled || changed.get().round() == initial.round()
                            })
                            .on_click(move || {
                                if enabled {
                                    save_value(value.with_untracked(|value| value.round() as u8));
                                }
                            }),
                    ),
            )
    })
}

fn pattern_settings(language: &str, pattern: Signal<Pattern>) -> View {
    let c = colors();
    let current = pattern.with_untracked(|pattern| *pattern);
    let mut buttons = cluster();
    for mode in [
        PatternMode::Bayer8,
        PatternMode::Bayer4,
        PatternMode::Stipple,
        PatternMode::Off,
    ] {
        let pattern = pattern.clone();
        let caption = match mode {
            PatternMode::Off => copy(language, "Off", "Aus"),
            PatternMode::Stipple => copy(language, "Stipple", "Punkte"),
            _ => mode.label(),
        };
        buttons = buttons.child(
            choice(caption, current.mode == mode)
                .grow()
                .disabled(c.contrast())
                .on_click(move || {
                    if !c.contrast() {
                        pattern.update(|value| value.mode = mode);
                    }
                }),
        );
    }
    let enabled = current.mode != PatternMode::Off && !c.contrast();
    let intensity = value_control(
        copy(language, "Pattern intensity", "Musterintensität").to_owned(),
        f32::from(current.intensity),
        20.0..=100.0,
        enabled,
        language,
        move |level| {
            pattern.update(|value| value.intensity = level.clamp(20, 100));
        },
    );
    let description = if c.contrast() {
        copy(
            language,
            "High contrast turns decorative patterns off.",
            "Hoher Kontrast schaltet Muster aus.",
        )
    } else {
        copy(
            language,
            "Session only · Applied to the canvas, inspector and panel headers.",
            "Nur für diese Sitzung · Für Hintergrund, Inspektor und Kopfbereiche.",
        )
    };
    card()
        .relative()
        .p(space::PANEL)
        .gap(space::GROUP)
        .child(dither(c.accent))
        .child(
            cluster()
                .justify_between()
                .child(
                    title(copy(language, "Ordered Dither", "Rastermuster"))
                        .text_size(scaled_font(14.))
                        .font_weight(600),
                )
                .child(badge(
                    if c.contrast() {
                        copy(language, "Off", "Aus")
                    } else {
                        current.mode.label()
                    },
                    c.accent,
                    c.accent_soft,
                )),
        )
        .child(note(description))
        .child(buttons)
        .child(intensity)
}

pub(crate) fn settings_view(
    status: Signal<String>,
    status_text: &str,
    theme_signal: Signal<Theme>,
    language: &str,
    diagnostics: View,
    offset: Signal<f32>,
    pattern: Signal<Pattern>,
) -> View {
    let current = load_settings();
    let mut themes = cluster();
    for (theme, key) in [
        (Theme::Dark, "theme.dark"),
        (Theme::Light, "theme.light"),
        (Theme::HighContrast, "theme.high-contrast"),
        (Theme::System, "theme.system"),
    ] {
        let label = tr(language, key);
        let pending = trf(language, "settings.theme-set", &[&label]);
        let status = status.clone();
        let theme_signal = theme_signal.clone();
        themes = themes.child(
            choice(label, theme == current.theme)
                .grow()
                .on_click(move || {
                    if save(&status, pending.clone(), |s| s.theme = theme) {
                        theme_signal.set(theme);
                    }
                }),
        );
    }
    let pending_launch = copy(
        language,
        "Saved · takes effect on next launch.",
        "Gespeichert · gilt beim nächsten Start.",
    );
    let scale_status = status.clone();
    let scale = value_control(
        tr(language, "settings.font-scale"),
        (current.font_scale * 100.) as f32,
        75.0..=200.0,
        true,
        language,
        move |percent| {
            save(
                &scale_status,
                format!("{percent}% · {pending_launch}"),
                |s| s.font_scale = f64::from(percent) / 100.0,
            );
        },
    );
    let mut languages = cluster();
    for (tag, label) in [("en", "English"), ("de", "Deutsch")] {
        let status = status.clone();
        languages = languages.child(
            choice(label, current.language.split('-').next() == Some(tag))
                .grow()
                .on_click(move || {
                    save(&status, format!("{label} · {pending_launch}"), |s| {
                        s.language = tag.into()
                    });
                }),
        );
    }
    let mut starts = cluster();
    let mut visibility = cluster();
    for &id in KNOWN_MODULE_IDS {
        let hidden = current.hidden_modules.iter().any(|value| value == id);
        let chosen = current.start_module == id;
        let name = crate::precision::module_label(language, id);
        let start_status = status.clone();
        let started = format!("{name} · {pending_launch}");
        starts = starts.child(choice(&name, chosen).disabled(hidden).on_click(move || {
            save(&start_status, started.clone(), |s| {
                s.start_module = id.into()
            });
        }));
        let label = if hidden {
            trf(language, "settings.hidden-suffix", &[&name])
        } else {
            name.clone()
        };
        let state = if hidden {
            copy(language, "Visible", "Sichtbar")
        } else {
            copy(language, "Hidden", "Ausgeblendet")
        };
        let status = status.clone();
        visibility =
            visibility.child(choice(label, !hidden).disabled(chosen).on_click(move || {
                save(
                    &status,
                    format!("{name}: {state} · {pending_launch}"),
                    |s| {
                        // Apply the displayed intent rather than blindly toggling a
                        // setting another desktop/CLI session may have just changed.
                        if hidden {
                            s.hidden_modules.retain(|value| value != id);
                        } else if !s.hidden_modules.iter().any(|value| value == id) {
                            s.hidden_modules.push(id.into());
                        }
                    },
                );
            }));
    }
    let compact = current.picker_compact;
    let picker_status = status.clone();
    let changed = format!(
        "{} · {}",
        tr(
            language,
            if compact {
                "picker.normal-label"
            } else {
                "picker.compact-label"
            }
        ),
        tr(language, "picker.appearance-updated")
    );
    let picker = action(tr(
        language,
        if compact {
            "picker.compact-label"
        } else {
            "picker.normal-label"
        },
    ))
    .on_click(move || {
        save(&picker_status, changed.clone(), |s| {
            s.picker_compact = !compact
        });
    });
    let export_status = status.clone();
    let import_status = status.clone();
    let io_rows = vec![
        action(tr(language, "settings.export")).on_click({
            let exported_template = wcleaner_core::resources::tr(language, "settings.exported");
            let export_error_template =
                wcleaner_core::resources::tr(language, "settings.export-error");
            move || {
                let settings = wcleaner_core::settings::load_settings();
                let result =
                    wcleaner_core::settings::serialize_settings(&settings).and_then(|document| {
                        wcleaner_core::settings::settings_path()
                            .map(|path| path.with_extension("export.json"))
                            .ok_or_else(|| "LOCALAPPDATA unavailable".to_string())
                            .and_then(|path| {
                                std::fs::write(&path, document)
                                    .map(|_| path.display().to_string())
                                    .map_err(|error| error.to_string())
                            })
                    });
                match result {
                    Ok(path) => export_status.set(exported_template.replacen("{}", &path, 1)),
                    Err(error) => export_status.set(export_error_template.replacen(
                        "{}",
                        &error.to_string(),
                        1,
                    )),
                };
            }
        }),
        action(tr(language, "settings.import")).on_click({
            let import_refused_template =
                wcleaner_core::resources::tr(language, "settings.import-refused");
            move || {
                // Imports are validated through the exact schema as the CLI:
                // unknown fields (including anything resembling consent) are
                // hard errors and leave existing settings untouched.
                let result = wcleaner_core::settings::settings_path()
                    .map(|path| path.with_extension("export.json"))
                    .ok_or_else(|| "LOCALAPPDATA unavailable".to_string())
                    .and_then(|path| {
                        std::fs::read_to_string(&path).map_err(|error| error.to_string())
                    })
                    .and_then(|document| wcleaner_core::settings::parse_settings(&document))
                    .and_then(|settings| wcleaner_core::settings::save_settings(&settings));
                match result {
                    Ok(()) => {
                        let language = wcleaner_core::settings::load_settings().language;
                        import_status.set(wcleaner_core::resources::tr(
                            &language,
                            "settings.import-success",
                        ))
                    }
                    Err(error) => import_status.set(import_refused_template.replacen(
                        "{}",
                        &error.to_string(),
                        1,
                    )),
                };
            }
        }),
    ];

    let mut content = stack().max_w(632.);
    if !status_text.is_empty() {
        content = content.child(note(status_text.to_owned()).text_color(rgb(colors().primary)));
    }
    content = content
        .child(setting(
            copy(language, "Appearance Theme", "Farbschema"),
            themes,
        ))
        .child(card().p(space::PANEL).child(scale))
        .child(pattern_settings(language, pattern))
        .child(setting(tr(language, "settings.language"), languages))
        .child(setting(tr(language, "settings.start-module"), starts))
        .child(setting(
            tr(language, "settings.visibility"),
            column()
                .w_full()
                .gap(space::RELATED)
                .child(note(copy(
                    language,
                    "The start module must stay visible.",
                    "Das Startmodul muss sichtbar bleiben.",
                )))
                .child(visibility),
        ))
        .child(setting(
            tr(language, "picker.title"),
            cluster().child(picker),
        ))
        .child(setting(
            tr(language, "settings.import-export"),
            cluster().children_vec(io_rows),
        ))
        .child(note(tr(language, "settings.note")))
        .child(setting(tr(language, "diagnostics.heading"), diagnostics));
    page(
        tr(language, "nav.settings"),
        copy(
            language,
            "Validated UI preferences shared with wcleaner-cli.",
            "Geprüfte Einstellungen für Desktop und wcleaner-cli.",
        ),
        None,
        offset,
        content,
    )
}
