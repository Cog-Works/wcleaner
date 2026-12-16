//! Presentation primitives for the Programs workbench. No scan or approval
//! state lives in this layer: animations stop when their native view unmounts.
use super::{ShellPalette, scaled_font};
use wcleaner_core::{AccountScope, InstallEntry, resources::tr};
use zgx::compose::prelude::*;

#[derive(Clone, Copy)]
pub(super) struct Ink {
    pub paper: u32,
    pub sidebar: u32,
    pub card: u32,
    pub tray: u32,
    pub selected: u32,
    pub fg: u32,
    pub muted: u32,
    pub edge: u32,
    pub accent: u32,
    pub on_accent: u32,
    pub caution: u32,
    pub contrast: bool,
    pub still: bool,
}

impl From<ShellPalette> for Ink {
    fn from(p: ShellPalette) -> Self {
        if p.nav_bg == 0 {
            return Self {
                paper: 0xffffff,
                sidebar: 0xffffff,
                card: 0xffffff,
                tray: 0xffffff,
                selected: 0xffffff,
                fg: 0,
                muted: 0,
                edge: 0,
                accent: 0,
                on_accent: 0xffffff,
                caution: 0,
                contrast: true,
                still: true,
            };
        }
        if p.content_bg == 0xf4f6f8 {
            return Self {
                paper: p.content_bg,
                sidebar: 0xe9eef5,
                card: 0xffffff,
                tray: 0xfafcff,
                selected: 0xd7e5ff,
                fg: 0x14213a,
                muted: 0x465b76,
                edge: 0xb9c9de,
                accent: 0x24529b,
                on_accent: 0xffffff,
                caution: 0x824600,
                contrast: false,
                still: false,
            };
        }
        Self {
            paper: p.content_bg,
            sidebar: 0x1a2232,
            card: p.card_bg,
            tray: 0x111622,
            selected: 0x2c4161,
            fg: 0xf0f4fc,
            muted: 0xadc0d7,
            edge: 0x3a4a62,
            accent: 0xa9c6ff,
            on_accent: 0x162743,
            caution: 0xffcd83,
            contrast: false,
            still: false,
        }
    }
}

impl Ink {
    pub fn action(self, label: impl Into<String>) -> View {
        let label = label.into();
        button()
            .px(10.)
            .py(6.)
            .rounded(6.)
            .border(1.)
            .border_color(rgb(self.edge))
            .bg(rgb(self.card))
            .text_color(rgb(self.fg))
            .hover(move |s| s.bg(rgb(self.selected)))
            .focus(move |s| s.border_color(rgb(self.accent)))
            .disabled_style(|s| s.opacity(0.58))
            .accessible_label(label.clone())
            .child(text(label).text_size(scaled_font(12.)).font_weight(600))
    }

    pub fn primary(self, label: impl Into<String>) -> View {
        self.action(label)
            .px(14.)
            .py(10.)
            .bg(rgb(self.accent))
            .border_color(rgb(self.accent))
            .text_color(rgb(self.on_accent))
            .hover(|s| s.opacity(0.9))
            .focus(move |s| s.border_color(rgb(self.on_accent)).border(2.))
    }

    pub fn line(self) -> View {
        div().h(1.).w_full().shrink_0().bg(rgb(self.edge))
    }

    pub fn hint(self, label: impl Into<String>) -> View {
        text(label.into())
            .text_color(rgb(self.muted))
            .text_size(scaled_font(12.))
            .text_wrap(true)
    }

    pub fn title(self, label: impl Into<String>) -> View {
        text(label.into())
            .text_color(rgb(self.fg))
            .text_size(scaled_font(18.))
            .font_weight(650)
    }

    pub fn tile(self, title: &str, size: f32) -> View {
        const COLORS: [u32; 7] = [
            0x3c5570, 0x764b32, 0x4b577d, 0x4b655c, 0x794b58, 0x734745, 0x654e79,
        ];
        let first = title.trim_start().chars().next().unwrap_or('?');
        let color = if self.contrast {
            0
        } else {
            COLORS[first as usize % COLORS.len()]
        };
        div()
            .size(size, size)
            .shrink_0()
            .rounded(size * 0.22)
            .bg(rgb(color))
            .items_center()
            .justify_center()
            .child(
                text(first.to_uppercase().to_string())
                    .text_color(rgb(0xffffff))
                    .text_size(size * 0.48)
                    .font_weight(650),
            )
    }

    pub fn header(
        self,
        entry: &InstallEntry,
        language: &str,
        status: String,
        action: View,
        scanning: bool,
    ) -> View {
        let scope = tr(
            language,
            match entry.account_scope {
                AccountScope::Machine => "workbench.machine",
                AccountScope::AllUsers => "workbench.all-users",
                AccountScope::CurrentUser => "workbench.current-user",
            },
        );
        let meta = [
            entry.version.as_deref(),
            entry.publisher.as_deref(),
            Some(scope.as_str()),
        ]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(" / ");
        let size = entry
            .size_bytes
            .map_or_else(|| "—".into(), |n| super::programs::format_size(Some(n)));
        let mut head = overlay()
            .w_full()
            .h(scaled_font(145.))
            .shrink_0()
            .overflow_hidden()
            .bg(rgb(self.card));
        if !self.contrast {
            head = head
                .bg_gradient(
                    0.,
                    [
                        GradientStop {
                            offset: 0.,
                            color: rgb(self.selected),
                        },
                        GradientStop {
                            offset: 1.,
                            color: rgb(self.sidebar),
                        },
                    ],
                )
                .child(texture());
            if scanning && !self.still {
                head = head.child(scan_sweep());
            }
        }
        head.child(
            column()
                .p(20.)
                .gap(12.)
                .justify_between()
                .child(
                    row()
                        .items_center()
                        .gap(14.)
                        .child(self.tile(&entry.display_name, scaled_font(56.)))
                        .child(
                            column()
                                .grow()
                                .flex_basis(0.)
                                .min_w(0.)
                                .gap(6.)
                                .child(
                                    text(entry.display_name.clone())
                                        .text_size(scaled_font(28.))
                                        .font_weight(650)
                                        .truncate(),
                                )
                                .child(self.hint(meta).truncate()),
                        )
                        .child(
                            column()
                                .items_end()
                                .gap(5.)
                                .child(self.hint(tr(language, "workbench.installed-size")))
                                .child(text(size).font_weight(650).text_size(scaled_font(22.))),
                        ),
                )
                .child(
                    row()
                        .gap(10.)
                        .items_center()
                        .child(self.hint(status).grow().flex_basis(0.).truncate())
                        .child(action),
                ),
        )
    }

    pub fn tray(self, detail: View, action: View) -> View {
        column()
            .w_full()
            .bg(rgb(self.tray))
            .shrink_0()
            .child(self.line())
            .child(
                row()
                    .w_full()
                    .items_center()
                    .gap(12.)
                    .px(22.)
                    .py(18.)
                    .child(detail.grow().flex_basis(0.).min_w(0.))
                    .child(action),
            )
    }

    pub fn inspector(self, body: View, enter: bool) -> View {
        let card = body
            .rounded(10.)
            .border(1.)
            .border_color(rgb(self.edge))
            .p(16.)
            .bg(rgb(self.card));
        if self.still || !enter {
            return card;
        }
        component(move |cx| {
            let elapsed = cx.state(0_f32);
            let value = elapsed.clone();
            let frames = cx.frames();
            cx.tasks().spawn(async move {
                let start = frames.next().await.time;
                loop {
                    let age = (frames.next().await.time - start).as_secs_f32();
                    if age >= SETTLE {
                        value.set(SETTLE);
                        break;
                    }
                    value.set(age);
                }
            });
            card.reactive_style(move || {
                let age = elapsed.get();
                Styles::new()
                    .translate(spring(age), 0.)
                    .opacity((age / 0.14).min(1.))
            })
        })
    }
}

const SETTLE: f32 = 0.50;

fn spring(age: f32) -> f32 {
    if age >= SETTLE {
        0.
    } else {
        30. * (-9. * age).exp() * (14. * age).cos()
    }
}

/// One path rather than a grid of interactive nodes; no frame work at rest.
fn texture() -> View {
    canvas(|(width, height)| {
        let mut surface = Canvas::new();
        let mut dots = Path::builder();
        for x in 0..36 {
            for y in 0..((height / 8.) as usize).min(48) {
                let x = width - 4. - 8. * x as f32;
                let y = 4. + 8. * y as f32;
                dots.move_to(x, y)
                    .line_to(x + 1.5, y)
                    .line_to(x + 1.5, y + 1.5)
                    .line_to(x, y + 1.5)
                    .close();
            }
        }
        if let Ok(path) = dots.build() {
            surface.fill(path, rgba(0x86acdf25));
        }
        surface
    })
}

/// An indeterminate sweep, not pretend percentage progress. The scanning
/// branch owns this task, so completion and cancellation both stop the clock.
fn scan_sweep() -> View {
    component(|cx| {
        let phase = cx.state(0_f32);
        let value = phase.clone();
        let frames = cx.frames();
        cx.tasks().spawn(async move {
            let start = frames.next().await.time;
            loop {
                let age = (frames.next().await.time - start).as_secs_f32();
                value.set((age / 1.7).min(1.));
                if age >= 1.7 {
                    break;
                }
            }
        });
        canvas(move |(width, height)| {
            let mut surface = Canvas::new();
            let x = (width + 164.) * phase.get() - 36.;
            let rect = zgx::scene::Rect::new(x - 120., 0., 152., height);
            surface.fill(
                Path::rectangle(rect),
                Brush::Linear {
                    start: Point::new(x - 120., 0.),
                    end: Point::new(x + 32., 0.),
                    stops: [
                        GradientStop {
                            offset: 0.,
                            color: rgba(0x77b7ff00),
                        },
                        GradientStop {
                            offset: 0.78,
                            color: rgba(0x77b7ff37),
                        },
                        GradientStop {
                            offset: 0.79,
                            color: rgba(0xabdaff83),
                        },
                        GradientStop {
                            offset: 1.,
                            color: rgba(0x77b7ff00),
                        },
                    ]
                    .into(),
                },
            );
            surface
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inspector_motion_has_one_small_overshoot_and_stops() {
        assert_eq!(spring(0.), 30.);
        assert!((-5.0..0.0).contains(&spring(0.2)));
        assert_eq!(spring(SETTLE), 0.);
        assert_eq!(spring(1.), 0.);
    }
}
