//! Precision's shared design system. Views use logical points, not physical
//! pixels. Type scales independently; hairlines, glyphs and corner radii are
//! geometry, not spacing. The painter never reads the user's filesystem.
mod icons;
mod shell;
pub(super) use shell::{Shell, ViewRef, active_label, module_label, precision_shell, work_area};
pub(super) use wcleaner_core::settings::{DiskPattern as PatternMode, DiskSurface as Pattern};

use super::scaled_font;
use std::{cell::Cell, sync::Arc};
use wcleaner_core::settings::Theme;
use zgx::{compose::prelude::*, scene::Insets};

/// The actual client area, in points. Edge-to-edge drawers must follow
/// the current window rather than ZGX's inset dialog defaults.
pub(super) struct Viewport(pub zgx::reactive::Signal<(f32, f32)>);

/// Gestalt proximity: attach a caption to its value, space peer controls a
/// little further apart, and give nested groups progressively larger insets.
/// Keep the page edge outside a card's padding; never add both to the child.
pub(super) mod space {
    pub const UNIT: f32 = 4.;
    // Inset titlebar: ZGX paints Windows' three 46pt caption buttons over
    // the client even while a modal is shown. Reserve a little breathing room.
    pub const CAPTION_BUTTONS: f32 = 38. * UNIT;
    pub const CAPTION_HEIGHT: f32 = 16. * UNIT;
    pub const TIGHT: f32 = UNIT; // glyph ↔ label, label ↔ value
    pub const RELATED: f32 = 2. * UNIT; // peers in one action or segmented control
    pub const GROUP: f32 = 3. * UNIT; // rows, siblings inside a section
    pub const PANEL: f32 = 4. * UNIT; // content within a card or inspector
    pub const SECTION: f32 = 5. * UNIT; // adjacent sections and page gutters
    pub const PAGE: f32 = 6. * UNIT; // full-page transitions and empty states
    pub const GUTTER: f32 = 9. * UNIT; // wide page edges
    pub const LARGE: f32 = 8. * UNIT; // separated regions
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Colors {
    pub canvas: u32,
    pub sidebar: u32,
    pub surface: u32,
    pub elevated: u32,
    pub hover: u32,
    pub active: u32,
    pub border: u32,
    pub strong: u32,
    pub soft: u32,
    pub selected: u32,
    pub peach: u32,
    pub lavender: u32,
    pub blue: u32,
    pub primary: u32,
    pub secondary: u32,
    pub muted: u32,
    pub accent: u32,
    pub safe: u32,
    pub caution: u32,
    pub danger: u32,
    pub accent_soft: u32,
    pub safe_soft: u32,
    pub caution_soft: u32,
    pub danger_soft: u32,
}

impl Colors {
    pub fn contrast(self) -> bool {
        self.canvas == 0
    }
    pub fn on_accent(self) -> u32 {
        if self.contrast() {
            0
        } else if self == DARK {
            self.canvas
        } else {
            0xffffff
        }
    }
}

// Sweep: semantic names mirror the Pen variables. Do not reuse the
// warm action colour for warnings or for irreversible confirmation.
const DARK: Colors = Colors {
    canvas: 0x101115,
    sidebar: 0x17181e,
    surface: 0x1b1c23,
    elevated: 0x24262e,
    hover: 0x272930,
    active: 0x392822,
    border: 0x303139,
    strong: 0x43454f,
    soft: 0x272930,
    selected: 0x34353f,
    primary: 0xf4f4f7,
    secondary: 0xb6b7c2,
    muted: 0x9496a5,
    accent: 0xff8054,
    peach: 0xffb284,
    lavender: 0xb8a4ff,
    blue: 0x809df8,
    safe: 0x76d7b6,
    caution: 0xe9c587,
    danger: 0xff8b86,
    accent_soft: 0x3b2722,
    safe_soft: 0x1c342e,
    caution_soft: 0x332d24,
    danger_soft: 0x3d252b,
};
const LIGHT: Colors = Colors {
    canvas: 0xf5f7fa,
    sidebar: 0xedf1f6,
    surface: 0xffffff,
    elevated: 0xf8fafc,
    hover: 0xe8edf4,
    active: 0xffe6da,
    border: 0xdce2eb,
    strong: 0xc7cfdc,
    soft: 0xe3e6ee,
    selected: 0xdae0e9,
    peach: 0x984516,
    lavender: 0x7043bd,
    blue: 0x345abf,
    primary: 0x0f172a,
    secondary: 0x475569,
    muted: 0x5d6e86,
    accent: 0xb83f14,
    safe: 0x047857,
    caution: 0xa35105,
    danger: 0xc42121,
    accent_soft: 0xffe8de,
    safe_soft: 0xe1f3ed,
    caution_soft: 0xfcf0df,
    danger_soft: 0xfce5e5,
};
const CONTRAST: Colors = Colors {
    canvas: 0x000000,
    sidebar: 0x000000,
    surface: 0x0a0a0a,
    elevated: 0x141414,
    hover: 0x222222,
    active: 0x0038ff,
    border: 0xffffff,
    strong: 0xffffff,
    soft: 0xffffff,
    selected: 0x414141,
    peach: 0xffc594,
    lavender: 0xd6bfff,
    blue: 0x9dcaff,
    primary: 0xffffff,
    secondary: 0xf0f0f0,
    muted: 0xd4d4d4,
    accent: 0x60a5fa,
    safe: 0x4ade80,
    caution: 0xfacc15,
    danger: 0xf87171,
    accent_soft: 0x002b80,
    safe_soft: 0x052e16,
    caution_soft: 0x422006,
    danger_soft: 0x450a0a,
};

pub(super) const fn palette(theme: Theme) -> Colors {
    match theme {
        Theme::HighContrast => CONTRAST,
        Theme::Light => LIGHT,
        Theme::Dark | Theme::System => DARK,
    }
}

// Like FONT_SCALE, appearance is local to the single UI thread. Each shell,
// route and portal construction resolves the same live theme before creating
// any child views, including virtualized rows mounted after a scroll.
thread_local! {
    static APPEARANCE: Cell<(Colors, Pattern)> = const { Cell::new((DARK, Pattern::INITIAL)) };
}

pub(super) fn configure(theme: Theme, pattern: Pattern) {
    APPEARANCE.set((palette(theme), pattern));
}

pub(super) fn pattern() -> Pattern {
    APPEARANCE.get().1
}

pub(super) fn colors() -> Colors {
    APPEARANCE.get().0
}

pub(super) fn icon(name: &str, color: u32, size: f32) -> View {
    let geometry = icons::geometry(name);
    let xml = format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="#{color:06x}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">{geometry}</svg>"##
    );
    let data = SvgData::new(xml.into_bytes()).expect("built-in Lucide icon");
    svg("", Arc::new(data))
        .size(size, size)
        .shrink_0()
        .pointer_events(false)
        .accessible_hidden()
}

/// Embedded variable type matches the design even on a clean Windows VM.
pub(super) fn heading(label: impl Into<String>, size: f64) -> View {
    text(label.into())
        .font_family(FontFamily::from("Geist"))
        .text_size(scaled_font(size))
        .font_weight(600)
        .text_color(rgb(colors().primary))
        .letter_spacing(if size >= 30. { -1. } else { -0.4 })
}

pub(super) fn mono(label: impl Into<String>, size: f64, color: u32) -> View {
    text(label.into())
        .font_family(FontFamily::from("Geist Mono"))
        .text_size(scaled_font(size))
        .text_color(rgb(color))
}

pub(super) fn caption(label: impl Into<String>) -> View {
    text(label.into().to_uppercase())
        .text_size(scaled_font(11.))
        .font_weight(600)
        .text_color(rgb(colors().muted))
        .letter_spacing(1.2)
}

/// One button style for primary and secondary actions. The accessible label
/// stays intact even when a compact view draws only the leading icon.
pub(super) fn control(label: impl Into<String>, accent: bool) -> View {
    let c = colors();
    let edge = if accent { c.accent } else { c.border };
    let bg = if accent { c.accent } else { c.elevated };
    let fg = if accent { c.on_accent() } else { c.primary };
    button()
        .flex_row()
        .items_center()
        .justify_center()
        .gap(space::RELATED)
        .min_h(scaled_font(32.).max(40.))
        .px(space::PANEL)
        .py(space::TIGHT)
        .bg(rgb(bg))
        .text_color(rgb(fg))
        .font_weight(600)
        .text_size(scaled_font(14.))
        .rounded(9.)
        .border(1.)
        .border_color(rgb(edge))
        .hover(move |s| {
            if accent {
                s.brightness(1.08)
            } else {
                s.bg(rgb(c.hover)).border_color(rgb(c.strong))
            }
        })
        .focus(move |s| {
            s.outline(2., rgb(if accent { c.primary } else { c.accent }))
                .outline_offset(-2.)
        })
        .disabled_style(|s| s.opacity(0.58))
        .accessible_label(label)
}

pub(super) fn action(label: impl Into<String>) -> View {
    let label = label.into();
    control(&label, false).child(text(label).text_size(scaled_font(14.)).font_weight(600))
}

/// A centered modal only needs extra vertical clearance at compact widths.
/// Keep its close/confirmation controls away from Windows' non-client hit
/// regions; scroll its contents instead of losing the buttons on short displays.
pub(super) fn clear_caption(cx: &Context, panel: View, width: f32) -> View {
    let Some(viewport) = cx.try_service::<Viewport>() else {
        return panel;
    };
    panel.reactive_style(move || {
        let (w, h) = viewport.0.get();
        if w < width + 2. * space::CAPTION_BUTTONS && h > 0. {
            Styles::new().max_h((h - 2. * (space::CAPTION_HEIGHT + space::TIGHT)).max(0.))
        } else {
            Styles::new()
        }
    })
}

/// Keep the thumb modest, but retain a wider hit strip. High contrast
/// preserves the platform's own controls and colors.
pub(super) fn rail() -> zgx::compose::ScrollbarStyle {
    if colors().contrast() {
        return Default::default();
    }
    zgx::compose::ScrollbarStyle {
        platform: Some(false),
        thickness: Some(space::TIGHT),
        active_thickness: Some(space::RELATED),
        strip: Some(space::GROUP),
        ends: Some(space::GROUP),
        track_fill: Some(false),
        ..Default::default()
    }
}

pub(super) fn rule() -> View {
    div().w_full().h(1.).shrink_0().bg(rgb(colors().border))
}

pub(super) fn bottom_edge() -> Insets {
    Insets {
        bottom: 1.,
        ..Default::default()
    }
}

pub(super) fn phrase<'a>(language: &str, en: &'a str, de: &'a str) -> &'a str {
    if language.split('-').next() == Some("de") {
        de
    } else {
        en
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spacing_tracks_nesting_and_stays_on_the_four_point_grid() {
        use space::*;
        let hierarchy = [TIGHT, RELATED, GROUP, PANEL, SECTION, PAGE, LARGE, GUTTER];
        assert!(hierarchy.windows(2).all(|p| p[0] < p[1]));
        for value in hierarchy {
            assert_eq!(value % 4., 0.);
        }
    }

    #[test]
    fn interfaces_use_the_sweep_palette_with_contrasting_text() {
        let colors = palette(Theme::Dark);
        assert_eq!(colors.accent, 0xff8054);
        assert_eq!(colors.on_accent(), 0x101115);
        for color in [colors.accent, colors.safe, colors.caution, colors.danger] {
            assert_ne!(color, colors.on_accent());
        }
    }

    #[test]
    fn contrast_removes_decorative_noise_and_preserves_boundaries() {
        let c = palette(Theme::HighContrast);
        assert!(c.contrast());
        assert_eq!(c.border, 0xffffff);
        assert_eq!(c.on_accent(), 0);
        assert_ne!(c.accent, c.on_accent());
    }
}
