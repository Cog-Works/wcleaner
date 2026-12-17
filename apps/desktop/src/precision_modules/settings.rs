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
    ui: &SettingsUiState,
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
            bump_settings_revision(ui);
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

/// Keep Precision's controls and hierarchical grouping; use the desktop host's
/// dialog handlers and shared validation for every persisted change.
#[allow(clippy::too_many_arguments)]
pub(crate) fn settings_view(
    status: Signal<String>,
    status_text: &str,
    theme_signal: Signal<Theme>,
    font_family_signal: Signal<wcleaner_core::settings::UiFontFamily>,
    settings_ui: SettingsUiState,
    language: &str,
    panels: SettingsPanels,
    pattern: Signal<Pattern>,
) -> View {
    let current = load_settings();
    let mut themes = cluster();
    for theme in [
        Theme::Dark,
        Theme::Light,
        Theme::HighContrast,
        Theme::System,
    ] {
        let label = localized_theme_label(theme, language);
        let pending = trf(language, "settings.theme-set", &[&label]);
        let status = status.clone();
        let ui = settings_ui.clone();
        let theme_signal = theme_signal.clone();
        themes = themes.child(
            choice(&label, theme == current.theme)
                .accessible_label(trf(language, "settings.theme-option", &[&label]))
                .grow()
                .on_click(move || {
                    if save(&ui, &status, pending.clone(), |s| s.theme = theme) {
                        theme_signal.set(theme);
                    }
                }),
        );
    }

    // Preserve the drag control for fine adjustment and expose the presets as
    // individually named buttons to keyboard and screen-reader users.
    let scale_status = status.clone();
    let scale_ui = settings_ui.clone();
    let scale_set = tr(language, "settings.font-scale-set");
    let scale = value_control(
        tr(language, "settings.font-scale"),
        (current.font_scale * 100.) as f32,
        75.0..=200.0,
        true,
        language,
        move |percent| {
            save(
                &scale_ui,
                &scale_status,
                scale_set.replacen("{}", &percent.to_string(), 1),
                |s| s.font_scale = f64::from(percent) / 100.0,
            );
        },
    );
    let mut presets = cluster();
    for percent in [75, 100, 125, 150, 200] {
        let status = status.clone();
        let ui = settings_ui.clone();
        let factor = f64::from(percent) / 100.;
        let label = format!("{percent}%");
        let pending = trf(language, "settings.font-scale-set", &[&percent.to_string()]);
        presets = presets.child(
            choice(&label, current.font_scale == factor)
                .accessible_label(trf(language, "settings.font-scale-option", &[&label]))
                .on_click(move || {
                    save(&ui, &status, pending.clone(), |s| s.font_scale = factor);
                }),
        );
    }
    let mut fonts = cluster();
    for family in UI_FONT_FAMILIES {
        let ui = settings_ui.clone();
        let status = status.clone();
        let family_signal = font_family_signal.clone();
        let label = localized_font_family_label(family, language);
        let pending = trf(language, "settings.font-family-set", &[&label]);
        fonts = fonts.child(
            choice(&label, family == current.font_family)
                .accessible_label(trf(language, "settings.font-family-option", &[&label]))
                .on_click(move || {
                    if save(&ui, &status, pending.clone(), |s| s.font_family = family) {
                        family_signal.set(family);
                    }
                }),
        );
    }
    let mut languages = cluster();
    for (tag, label) in [("en", "English"), ("de", "Deutsch")] {
        let ui = settings_ui.clone();
        let status = status.clone();
        let pending = trf(language, "settings.language-set", &[label]);
        languages = languages.child(
            choice(label, current.language.split('-').next() == Some(tag))
                .accessible_label(trf(language, "settings.language-option", &[label]))
                .grow()
                .on_click(move || {
                    save(&ui, &status, pending.clone(), |s| s.language = tag.into());
                }),
        );
    }
    let mut starts = cluster();
    let mut visibility = cluster();
    for &id in KNOWN_MODULE_IDS {
        let hidden = current.hidden_modules.iter().any(|value| value == id);
        let chosen = current.start_module == id;
        let name = crate::precision::module_label(language, id);
        let accessible = localized_module_label(id, language);
        let start_status = status.clone();
        let started = trf(language, "settings.start-module-set", &[&accessible]);
        let start_ui = settings_ui.clone();
        starts = starts.child(
            choice(&name, chosen)
                .accessible_label(trf(
                    language,
                    "settings.start-module-option",
                    &[&accessible],
                ))
                .disabled(hidden)
                .on_click(move || {
                    save(&start_ui, &start_status, started.clone(), |s| {
                        s.start_module = id.into()
                    });
                }),
        );
        let label = if hidden {
            trf(language, "settings.hidden-suffix", &[&name])
        } else {
            name
        };
        let key = if hidden {
            "settings.show-module-option"
        } else {
            "settings.hide-module-option"
        };
        let pending = trf(language, "settings.visibility-updated", &[&accessible]);
        let status = status.clone();
        let ui = settings_ui.clone();
        visibility = visibility.child(
            choice(label, !hidden)
                .accessible_label(trf(language, key, &[&accessible]))
                .on_click(move || {
                    // Apply only the displayed intent. The shared schema rejects
                    // hiding the start module without ever writing the document.
                    save(&ui, &status, pending.clone(), |s| {
                        if hidden {
                            s.hidden_modules.retain(|value| value != id);
                        } else if !s.hidden_modules.iter().any(|value| value == id) {
                            s.hidden_modules.push(id.into());
                        }
                    });
                }),
        );
    }
    let compact = current.picker_compact;
    let picker_status = status.clone();
    let picker_ui = settings_ui.clone();
    let changed = tr(language, "picker.appearance-updated");
    let picker_label = tr(
        language,
        if compact {
            "picker.compact-label"
        } else {
            "picker.normal-label"
        },
    );
    let picker = action(&picker_label)
        .accessible_label(trf(
            language,
            "settings.picker-density-option",
            &[&picker_label],
        ))
        .on_click(move || {
            save(&picker_ui, &picker_status, changed.clone(), |s| {
                s.picker_compact = !compact
            });
        });
    let tray = current.minimize_to_tray;
    let tray_status = status.clone();
    let tray_ui = settings_ui.clone();
    let changed = tr(language, "settings.tray-return-updated");
    let tray_label = tr(
        language,
        if tray {
            "settings.tray-return-enabled"
        } else {
            "settings.tray-return-disabled"
        },
    );
    let tray_picker = action(&tray_label)
        .accessible_label(trf(language, "settings.tray-return-option", &[&tray_label]))
        .on_click(move || {
            save(&tray_ui, &tray_status, changed.clone(), |s| {
                s.minimize_to_tray = !tray
            });
        });

    let export_ui = settings_ui.clone();
    let import_ui = settings_ui.clone();
    let export_language = language.to_owned();
    let import_language = language.to_owned();
    let export_status = status.clone();
    let io_rows = vec![
        action(tr(language, "settings.export")).on_click(move || {
            spawn_settings_export_dialog(
                export_ui.clone(),
                export_status.clone(),
                export_language.clone(),
            );
        }),
        action(tr(language, "settings.import")).on_click(move || {
            spawn_settings_import_dialog(
                import_ui.clone(),
                status.clone(),
                theme_signal.clone(),
                font_family_signal.clone(),
                import_language.clone(),
            );
        }),
    ];

    let mut content = stack().max_w(632.);
    if !status_text.is_empty() {
        content = content.child(
            note(status_text.to_owned())
                .role(zgx::semantics::Role::Status)
                .text_color(rgb(colors().primary)),
        );
    }
    content = content
        .child(setting(
            copy(language, "Appearance Theme", "Farbschema"),
            themes,
        ))
        .child(
            card()
                .p(space::PANEL)
                .gap(space::RELATED)
                .child(scale)
                .child(presets),
        )
        .child(pattern_settings(language, pattern))
        .child(setting(tr(language, "settings.font-family"), fonts))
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
            cluster().child(picker).child(tray_picker),
        ))
        .child(setting(
            tr(language, "settings.import-export"),
            cluster().children_vec(io_rows),
        ))
        .child(note(tr(language, "settings.note")))
        .child(card().p(space::PANEL).child(panels.updates))
        .child(setting(
            tr(language, "diagnostics.heading"),
            panels.diagnostics,
        ));
    page(
        tr(language, "nav.settings"),
        trf(
            language,
            "settings.current-summary",
            &[
                &localized_theme_label(current.theme, language),
                &format!("{:.0}", current.font_scale * 100.),
                &localized_font_family_label(current.font_family, language),
                &localized_module_label(&current.start_module, language),
                &current.language,
            ],
        ),
        None,
        settings_ui.scroll,
        content,
    )
}
