//! Precision's shared design system. Views use logical points, not physical
//! pixels. Type scales independently; hairlines, glyphs and corner radii are
//! geometry, not spacing. The painter never reads the user's filesystem.
mod icons;
mod shell;
mod texture;
pub(super) use shell::{Shell, ViewRef, module_label, precision_shell};
pub(super) use texture::{Pattern, PatternMode, dither, hero, threshold};

use super::scaled_font;
use std::{cell::Cell, sync::Arc};
use wcleaner_core::settings::Theme;
use zgx::{compose::prelude::*, scene::Insets};

/// Gestalt proximity: attach a caption to its value, space peer controls a
/// little further apart, and give nested groups progressively larger insets.
/// Keep the page edge outside a card's padding; never add both to the child.
pub(super) mod space {
    pub const UNIT: f32 = 4.;
    pub const TIGHT: f32 = UNIT; // glyph ↔ label, label ↔ value
    pub const RELATED: f32 = 2. * UNIT; // peers in one action or segmented control
    pub const GROUP: f32 = 3. * UNIT; // rows, siblings inside a section
    pub const PANEL: f32 = 4. * UNIT; // content within a card or inspector
    pub const SECTION: f32 = 5. * UNIT; // adjacent sections and page gutters
    pub const PAGE: f32 = 6. * UNIT; // full-page transitions and empty states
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
        if self.contrast() { 0 } else { 0xffffff }
    }
}

const DARK: Colors = Colors {
    canvas: 0x0b0e14,
    sidebar: 0x0f131b,
    surface: 0x141923,
    elevated: 0x1b2230,
    hover: 0x1f242d,
    active: 0x192841,
    border: 0x252a34,
    strong: 0x353b48,
    primary: 0xeef2f7,
    secondary: 0x9aa6b8,
    muted: 0x758399,
    accent: 0x3b82f6,
    safe: 0x10b981,
    caution: 0xf59e0b,
    danger: 0xef4444,
    accent_soft: 0x182a46,
    safe_soft: 0x0e2b29,
    caution_soft: 0x342a1b,
    danger_soft: 0x342027,
};
const LIGHT: Colors = Colors {
    canvas: 0xf5f7fa,
    sidebar: 0xedf1f6,
    surface: 0xffffff,
    elevated: 0xf8fafc,
    hover: 0xe8edf4,
    active: 0xdce7fa,
    border: 0xdce2eb,
    strong: 0xc7cfdc,
    primary: 0x0f172a,
    secondary: 0x475569,
    muted: 0x5d6e86,
    accent: 0x2563eb,
    safe: 0x047857,
    caution: 0xa35105,
    danger: 0xc42121,
    accent_soft: 0xe4edfd,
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

pub(super) fn mono(label: impl Into<String>, size: f64, color: u32) -> View {
    text(label.into())
        .font_family(FontFamily::Monospace)
        .text_size(scaled_font(size))
        .text_color(rgb(color))
}

pub(super) fn caption(label: impl Into<String>) -> View {
    text(label.into().to_uppercase())
        .text_size(scaled_font(10.))
        .font_weight(500)
        .text_color(rgb(colors().muted))
        .letter_spacing(0.55)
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
        .min_h(scaled_font(32.).max(32.))
        .px(space::GROUP)
        .py(space::TIGHT)
        .bg(rgb(bg))
        .text_color(rgb(fg))
        .font_weight(500)
        .text_size(scaled_font(12.))
        .rounded(6.)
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
    control(&label, false).child(text(label).text_size(scaled_font(12.)))
}

pub(super) fn primary(label: impl Into<String>) -> View {
    let label = label.into();
    control(&label, true).child(text(label).text_size(scaled_font(12.)))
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
        let hierarchy = [TIGHT, RELATED, GROUP, PANEL, SECTION, PAGE, LARGE];
        assert!(hierarchy.windows(2).all(|p| p[0] < p[1]));
        for value in hierarchy {
            assert_eq!(value % 4., 0.);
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
