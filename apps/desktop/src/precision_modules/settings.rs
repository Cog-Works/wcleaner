use super::*;
use crate::precision::{Pattern, PatternMode};
use wcleaner_core::settings::{AccentColor, KNOWN_MODULE_IDS, Theme, UiSettings, save_settings};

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
    let mut settings = ui.current_settings();
    let language = settings.language.clone();
    change(&mut settings);
    match save_settings(&settings) {
        Ok(()) => {
            // A save is one appearance update. Several sequential paints
            // would replace the just-remounted control before ZGX restores
            // keyboard focus from the first branch change.
            ui.runtime.batch(|| {
                if ui.accent.with_untracked(|a| *a != settings.accent_color) {
                    ui.accent.set(settings.accent_color);
                }
                let surface = Pattern::from(&settings);
                if ui.surface.with_untracked(|s| *s != surface) {
                    ui.surface.set(surface);
                }
                if ui
                    .reduce_motion
                    .with_untracked(|m| *m != settings.reduce_motion)
                {
                    ui.reduce_motion.set(settings.reduce_motion);
                }
                bump_settings_revision(ui);
                status.set(success.into());
            });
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
                            .font_family(tok::FONT_MONO),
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

/// The slider owns the gesture until release. Updating the global palette
/// during a drag would unmount the control and lose pointer capture. Keyboard
/// and assistive-technology adjustments have no gesture and commit directly.
fn surface_intensity(
    language: &str,
    current: Pattern,
    enabled: bool,
    ui: SettingsUiState,
    status: Signal<String>,
) -> View {
    use zgx::input::{EventPhase, InputEvent, PointerButton};
    let label = copy(language, "Intensity", "Intensität");
    let name = copy(language, "Surface intensity", "Oberflächenintensität");
    let saved = copy(
        language,
        "Disk surface updated.",
        "Laufwerksansicht aktualisiert.",
    );
    component(move |cx| {
        let c = colors();
        let value = cx.state(f32::from(current.intensity));
        let displayed = value.clone();
        let level = value.clone();
        let dragging = cx.state(false);
        let gesture = dragging.clone();
        cx.retain(cx.runtime().effect(move || {
            if !enabled || gesture.get() {
                return;
            }
            let intensity = level.get().round().clamp(0., 100.) as u8;
            if current.intensity != intensity {
                save(&ui, &status, saved, |s| {
                    s.disk_surface.intensity = intensity
                });
            }
        }));
        row()
            .w_full()
            .min_h(40.)
            .items_center()
            .gap(space::PANEL)
            .flex_wrap()
            .child(title(label).text_size(scaled_font(15.)).grow())
            .child(
                row()
                    .w(308.)
                    .max_w_percent(100.)
                    .min_w(0.)
                    .gap(space::PANEL)
                    .items_center()
                    .on_event(move |cx| {
                        if cx.phase != EventPhase::Capture {
                            return;
                        }
                        match &cx.event {
                            InputEvent::PointerDown {
                                button: PointerButton::Primary,
                                ..
                            } => {
                                dragging.set(true);
                            }
                            InputEvent::PointerUp { .. }
                            | InputEvent::PointerCancel
                            | InputEvent::Blur => {
                                dragging.set(false);
                            }
                            _ => {}
                        }
                    })
                    .child(
                        slider(name, value, 0.0..=100.0)
                            .step(1.)
                            .bg(rgba(0))
                            .border(0.)
                            .grow()
                            .min_w(0.)
                            .h(28.)
                            .text_color(rgb(c.accent))
                            .disabled(!enabled),
                    )
                    .child(
                        text_signal(move || format!("{:.0}%", displayed.get()))
                            .font_family(tok::FONT_MONO)
                            .text_size(scaled_font(14.))
                            .text_color(rgb(c.secondary))
                            .shrink_0(),
                    ),
            )
    })
}

fn pattern_settings(
    language: &str,
    current: Pattern,
    ui: &SettingsUiState,
    status: &Signal<String>,
) -> View {
    let c = colors();
    let (glide, mut buttons) = sliding_tabs("patterns");
    for mode in [
        PatternMode::Bayer8,
        PatternMode::Bayer4,
        PatternMode::Stipple,
        PatternMode::Off,
    ] {
        let caption = match mode {
            PatternMode::Off => copy(language, "Off", "Aus"),
            PatternMode::Stipple => copy(language, "Stipple", "Punkte"),
            PatternMode::Bayer8 => "Bayer 8×8",
            PatternMode::Bayer4 => "Bayer 4×4",
        };
        let ui = ui.clone();
        let status = status.clone();
        let saved = copy(
            language,
            "Disk surface updated.",
            "Laufwerksansicht aktualisiert.",
        );
        buttons = buttons.child(
            choice_in(
                &glide,
                caption,
                if c.contrast() {
                    mode == PatternMode::Off
                } else {
                    current.mode == mode
                },
            )
            .disabled(c.contrast())
            .accessible_label(caption)
            .on_click(move || {
                if !c.contrast() {
                    save(&ui, &status, saved, |s| s.disk_surface.mode = mode);
                }
            }),
        );
    }
    let enabled = current.mode != PatternMode::Off && !c.contrast();
    let description = if c.contrast() {
        copy(
            language,
            "High contrast turns decorative patterns off.",
            "Hoher Kontrast schaltet Muster aus.",
        )
    } else {
        copy(
            language,
            "Choose the pattern used to distinguish blocks on the storage map.",
            "Wähle das Muster zur Unterscheidung der Blöcke auf der Speicherkarte.",
        )
    };
    card()
        .p(space::PAGE)
        .min_h(228.)
        .gap(space::PANEL)
        .justify_between()
        .child(headline(
            copy(language, "Disk surface", "Laufwerksansicht"),
            20.,
        ))
        .child(
            note(description)
                .text_size(scaled_font(14.))
                .line_height(scaled_font(22.)),
        )
        .child(buttons)
        .child(surface_intensity(
            language,
            current,
            enabled,
            ui.clone(),
            status.clone(),
        ))
}

fn motion_preference(
    language: &str,
    current: bool,
    ui: SettingsUiState,
    status: Signal<String>,
) -> View {
    let label = copy(language, "Reduce motion", "Bewegung reduzieren");
    let description = copy(
        language,
        "Replace animated sweeps, sliding panels and page transitions with instant changes. Your system motion preference takes priority.",
        "Animationen, gleitende Bereiche und Seitenübergänge sofort anzeigen. Die Systemeinstellung hat Vorrang.",
    );
    let confirmation = if current {
        copy(
            language,
            "Using system motion preferences.",
            "Bewegung folgt dem System.",
        )
    } else {
        copy(language, "Motion reduced.", "Bewegung reduziert.")
    };
    switch_card(
        "reduce-motion",
        label,
        description,
        current,
        true,
        move || {
            save(&ui, &status, confirmation, |s| s.reduce_motion = !current);
        },
    )
}

fn glass_preference(
    language: &str,
    current: bool,
    ui: SettingsUiState,
    status: Signal<String>,
) -> View {
    let contrast = colors().contrast();
    let label = copy(language, "Frosted glass", "Milchglas");
    let description = if contrast {
        copy(
            language,
            "High contrast keeps every surface solid.",
            "Hoher Kontrast hält alle Flächen deckend.",
        )
    } else {
        copy(
            language,
            "Let the background show softly through the panels. Turn it off for solid panels, or if the app feels slow.",
            "Der Hintergrund scheint weich durch die Flächen. Für deckende Flächen oder bei langsamer Darstellung ausschalten.",
        )
    };
    let confirmation = if current {
        copy(language, "Panels are solid.", "Flächen sind deckend.")
    } else {
        copy(
            language,
            "Panels are frosted glass.",
            "Flächen sind aus Milchglas.",
        )
    };
    switch_card(
        "frosted-glass",
        label,
        description,
        current && !contrast,
        !contrast,
        move || {
            save(&ui, &status, confirmation, |s| s.frosted_glass = !current);
        },
    )
}

/// One preference that is either on or off, with what it does underneath.
fn switch_card(
    id: &'static str,
    label: &str,
    description: &str,
    current: bool,
    enabled: bool,
    toggle: impl Fn() + 'static,
) -> View {
    let c = colors();
    let toggle = button()
        .id(format!("settings-{id}"))
        .flex_row()
        .items_center()
        .justify_start()
        .shrink_0()
        .size(40., 24.)
        .rounded(12.)
        .p(space::TIGHT)
        .border(if c.contrast() { 1. } else { 0. })
        .border_color(rgb(c.primary))
        .bg(rgb(switch_track(current)))
        .role(zgx::semantics::Role::Switch)
        .accessible_label(label)
        .accessible_description(description)
        .checked_when(move || current)
        .disabled(!enabled)
        .disabled_style(|s| s.opacity(0.58))
        .hover(|s| s.brightness(1.1))
        .focus(move |s| s.outline(2., rgb(c.accent)).outline_offset(2.))
        .on_click(toggle);
    card()
        .p(space::PAGE)
        .gap(space::PANEL)
        .justify_center()
        .child(
            row()
                .w_full()
                .items_center()
                .gap(space::PANEL)
                .child(headline(label, 19.).grow().min_w(0.))
                .child(
                    toggle.child(crate::motion::travel(
                        id,
                        if current { 16. } else { 0. },
                        div()
                            .size(16., 16.)
                            .rounded(8.)
                            .bg(rgb(if current { c.on_accent() } else { c.primary }))
                            .pointer_events(false)
                            .accessible_hidden(),
                    )),
                ),
        )
        .child(
            note(description)
                .text_size(scaled_font(14.))
                .line_height(scaled_font(22.)),
        )
}

fn disk_preview(language: &str) -> View {
    let c = colors();
    // These four sample sizes are explicitly a static preview. No inventory
    // data or consent state flows into it or back out of it.
    let sample = copy(language, "Example", "Beispiel");
    let values = vec![412_000_000, 284_000_000, 118_500_000, 96_400_000];
    let disk = component(move |cx| {
        let mask = cx.state(vec![true; values.len()]);
        crate::motion::platter(448., values, vec![0, 1, 3, 2], mask, sample, None)
    });
    let mut legend = cluster().w_full().justify_between().min_h(40.);
    for kind in 0..4 {
        legend = legend.child(
            row()
                .items_center()
                .gap(space::RELATED)
                .child(kind_dot(kind))
                .child(note(kind_name(kind, language))),
        );
    }
    card()
        .w(496.)
        .max_w_percent(100.)
        .shrink_0()
        .min_h(682.)
        .bg(c.fill(c.sidebar))
        .p(space::PAGE)
        .gap(space::PANEL)
        .justify_start()
        .items_center()
        .align_self(zgx::scene::Align::Start)
        .when_container(narrow(1120.), |s| {
            s.min_h(0.).align_self(zgx::scene::Align::Center)
        })
        .child(
            cluster()
                .w_full()
                .justify_between()
                .child(headline(
                    copy(language, "Disk preview", "Laufwerksvorschau"),
                    20.,
                ))
                .child(badge(
                    copy(language, "Junk Files", "Datenmüll"),
                    c.secondary,
                    c.elevated,
                )),
        )
        .child(disk)
        .child(line())
        .child(legend)
}

/// Reset just these four cards. Account, module, support and update
/// preferences live in the same document but are not display defaults.
fn reset_appearance(settings: &mut UiSettings) {
    let defaults = UiSettings::default();
    settings.theme = defaults.theme;
    settings.accent_color = defaults.accent_color;
    settings.font_scale = defaults.font_scale;
    settings.reduce_motion = defaults.reduce_motion;
    settings.frosted_glass = defaults.frosted_glass;
    settings.disk_surface = defaults.disk_surface;
}

fn accent_options(
    language: &str,
    current: AccentColor,
    ui: &SettingsUiState,
    status: &Signal<String>,
) -> View {
    let c = colors();
    let high_contrast = c.contrast();
    let theme = if c.is_light() {
        Theme::Light
    } else {
        Theme::Dark
    };
    let mut options = cluster()
        .w_full()
        .role(zgx::semantics::Role::Group)
        .accessible_label(tr(language, "settings.accent"));
    for accent in AccentColor::ALL {
        let name = tr(language, &format!("accent.{}", accent.as_str()));
        let selected = accent == current;
        let bg = if selected { c.active } else { c.sidebar };
        let swatch = if high_contrast {
            c.secondary
        } else {
            crate::precision::palette(theme, accent).accent
        };
        let saved = trf(language, "settings.accent-set", &[&name]);
        let ui = ui.clone();
        let status = status.clone();
        options = options.child(
            button()
                .id(format!("settings-accent-{}", accent.as_str()))
                .accessible_label(trf(language, "settings.accent-option", &[&name]))
                .pressed_when(move || selected)
                .disabled(high_contrast)
                .disabled_style(|s| s.opacity(1.))
                .flex_row()
                .items_center()
                .min_h(scaled_font(34.).max(40.))
                .gap(space::RELATED)
                .px(space::GROUP)
                .py(space::TIGHT)
                .rounded(8.)
                .bg(c.fill(bg))
                .border(1.)
                .border_color(rgb(if selected { c.accent } else { c.strong }))
                .hover(move |s| s.bg(c.fill(if selected { bg } else { c.hover })))
                .active(move |s| s.bg(c.fill(if selected { bg } else { c.selected })))
                .focus(move |s| s.outline(2., rgb(c.accent)).outline_offset(-2.))
                .child(
                    div()
                        .size(12., 12.)
                        .shrink_0()
                        .rounded(6.)
                        .bg(rgb(swatch))
                        .pointer_events(false)
                        .accessible_hidden(),
                )
                .child(
                    text(name)
                        .text_size(scaled_font(13.))
                        .text_color(rgb(c.primary))
                        .font_weight(if selected { 600 } else { 500 }),
                )
                .child(if selected {
                    icon("check", c.accent, 15.)
                } else {
                    div().size(15., 15.).shrink_0().accessible_hidden()
                })
                .on_click(move || {
                    if !selected {
                        save(&ui, &status, saved.clone(), |s| s.accent_color = accent);
                    }
                }),
        );
    }
    let group = column()
        .w_full()
        .min_w(0.)
        .gap(space::RELATED)
        .child(title(tr(language, "settings.accent")).text_size(scaled_font(15.)))
        .child(options);
    if high_contrast {
        group.child(note(tr(language, "settings.accent-contrast")))
    } else {
        group
    }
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
    let current = settings_ui.current_settings();
    let reset_ui = settings_ui.clone();
    let reset_status = status.clone();
    let reset_theme = theme_signal.clone();
    let reset_label = copy(language, "Reset defaults", "Zurücksetzen");
    let reset_message = copy(
        language,
        "Appearance reset. Font scale applies on restart.",
        "Darstellung zurückgesetzt. Schriftgrad ab dem nächsten Start.",
    );
    let reset = icon_action("rotate-ccw", reset_label, false)
        .on_click(move || {
            reset_ui.runtime.batch(|| {
                if save(&reset_ui, &reset_status, reset_message, reset_appearance) {
                    reset_theme.set(UiSettings::default().theme);
                }
            });
        })
        .tooltip(copy(
            language,
            "Reset theme, accent, font scale, disk surface, glass and motion only.",
            "Nur Design, Akzentfarbe, Schriftgrad, Laufwerksansicht, Milchglas und Bewegung zurücksetzen.",
        ));
    let (glide, mut themes) = sliding_tabs("themes");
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
            choice_in(&glide, &label, theme == current.theme)
                .accessible_label(trf(language, "settings.theme-option", &[&label]))
                .on_click(move || {
                    ui.runtime.batch(|| {
                        if save(&ui, &status, pending.clone(), |s| s.theme = theme) {
                            theme_signal.set(theme);
                        }
                    });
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
    let mut quick_scale = tabs();
    for percent in [75, 90, 100, 110, 125, 150, 200] {
        let status = status.clone();
        let ui = settings_ui.clone();
        let factor = f64::from(percent) / 100.;
        let label = format!("{percent}%");
        let pending = trf(language, "settings.font-scale-set", &[&percent.to_string()]);
        let option = choice(&label, (current.font_scale - factor).abs() < f64::EPSILON)
            .accessible_label(trf(language, "settings.font-scale-option", &[&label]))
            .on_click(move || {
                save(&ui, &status, pending.clone(), |s| s.font_scale = factor);
            });
        if matches!(percent, 90 | 100 | 110) {
            quick_scale = quick_scale.child(option);
        } else {
            presets = presets.child(option);
        }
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
                    ui.runtime.batch(|| {
                        if save(&ui, &status, pending.clone(), |s| s.font_family = family) {
                            family_signal.set(family);
                        }
                    });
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
    // Home can be the start page. It can't be hidden, so it is only here.
    let home = localized_module_label(wcleaner_core::settings::HOME_PAGE_ID, language);
    let pending = trf(language, "settings.start-module-set", &[&home]);
    let (ui, state) = (settings_ui.clone(), status.clone());
    starts = starts.child(
        choice(
            &home,
            current.start_module == wcleaner_core::settings::HOME_PAGE_ID,
        )
        .accessible_label(trf(language, "settings.start-module-option", &[&home]))
        .on_click(move || {
            save(&ui, &state, pending.clone(), |s| {
                s.start_module = wcleaner_core::settings::HOME_PAGE_ID.into()
            });
        }),
    );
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

    let appearance = card()
        .min_h(207.)
        .p(space::PAGE)
        .gap(space::PANEL)
        .justify_between()
        .child(headline(copy(language, "Appearance", "Darstellung"), 20.))
        .child(themes)
        .child(accent_options(
            language,
            current.accent_color,
            &settings_ui,
            &status,
        ))
        .child(line())
        .child(
            cluster()
                .w_full()
                .min_h(40.)
                .justify_between()
                .child(title(tr(language, "settings.font-scale")).text_size(scaled_font(15.)))
                .child(quick_scale),
        );
    let preferences = column()
        .min_w(0.)
        .grow()
        .gap(space::SECTION)
        .when_container(narrow(1120.), |s| s.w_full())
        .child(appearance)
        .child(pattern_settings(
            language,
            pattern.with_untracked(|s| *s),
            &settings_ui,
            &status,
        ))
        .child(glass_preference(
            language,
            current.frosted_glass,
            settings_ui.clone(),
            status.clone(),
        ))
        .child(motion_preference(
            language,
            current.reduce_motion,
            settings_ui.clone(),
            status.clone(),
        ));
    let editor = row()
        .w_full()
        .gap(space::PAGE + space::TIGHT)
        .when_container(narrow(1120.), |s| s.flex_col().gap(space::SECTION))
        .child(preferences)
        .child(disk_preview(language));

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

    let mut content = stack();
    if !status_text.is_empty() {
        content = content.child(
            note(status_text.to_owned())
                .role(zgx::semantics::Role::Status)
                .text_color(rgb(colors().primary)),
        );
    }
    content = content
        .child(editor)
        .child(
            card()
                .p(space::PANEL)
                .gap(space::RELATED)
                .child(scale)
                .child(presets),
        )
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
        copy(
            language,
            "Adjust how WCleaner displays your files and moves between views.",
            "Passe die Dateiansicht und die Übergänge zwischen Ansichten an.",
        ),
        Some(reset),
        settings_ui.scroll,
        content,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use wcleaner_core::settings::DiskSurface;

    #[test]
    fn reset_leaves_navigation_and_update_consent_untouched() {
        let mut settings = UiSettings {
            theme: Theme::Light,
            accent_color: AccentColor::Violet,
            font_scale: 1.5,
            font_family: wcleaner_core::settings::UiFontFamily::Georgia,
            reduce_motion: true,
            frosted_glass: false,
            disk_surface: DiskSurface {
                mode: PatternMode::Off,
                intensity: 10,
            },
            start_module: "junk-files".into(),
            hidden_modules: vec!["programs".into()],
            language: "de".into(),
            update_checks_enabled: true,
            ..UiSettings::default()
        };
        reset_appearance(&mut settings);
        assert_eq!(settings.theme, Theme::Dark);
        assert_eq!(settings.accent_color, AccentColor::Orange);
        assert_eq!(settings.font_scale, 1.);
        assert_eq!(
            settings.font_family,
            wcleaner_core::settings::UiFontFamily::Georgia
        );
        assert!(!settings.reduce_motion);
        assert!(settings.frosted_glass);
        assert_eq!(settings.disk_surface, DiskSurface::INITIAL);
        assert_eq!(settings.language, "de");
        assert!(settings.update_checks_enabled);
        assert_eq!(settings.start_module, "junk-files");
        assert_eq!(settings.hidden_modules, ["programs"]);
    }
}
