//! Precision's shared design system. Views use logical points, not physical
//! pixels. Type scales independently; hairlines, glyphs and corner radii are
//! geometry, not spacing. The painter never reads the user's filesystem.
mod backdrop;
mod icons;
mod launcher;
mod shell;
pub(super) use launcher::{Action, palette as action_palette};
pub(super) use shell::{
    Feedback, Shell, ViewRef, action_bar, active_label, bar_button, module_label, module_name,
    place, precision_shell, work_area,
};
pub(super) use wcleaner_core::settings::DiskPattern as PatternMode;

use super::scaled_font;
use std::{
    cell::{Cell, RefCell},
    collections::HashMap,
    sync::Arc,
};
use wcleaner_core::settings::{AccentColor, DiskSurface, Theme, UiSettings};
use zgx::{
    compose::prelude::*,
    scene::{Color, Insets},
};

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

/// How surfaces are drawn: the storage map's texture, and whether the floating
/// panels are frosted glass. It travels with the theme and the accent, so
/// every view that follows those follows this too.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Pattern {
    pub mode: PatternMode,
    pub intensity: u8,
    pub glass: bool,
}

impl Pattern {
    /// Opaque. The saved settings decide whether the glass is on.
    pub const INITIAL: Self = Self {
        mode: DiskSurface::INITIAL.mode,
        intensity: DiskSurface::INITIAL.intensity,
        glass: false,
    };
}

impl Default for Pattern {
    fn default() -> Self {
        Self::INITIAL
    }
}

impl From<&UiSettings> for Pattern {
    fn from(settings: &UiSettings) -> Self {
        Self {
            mode: settings.disk_surface.mode,
            intensity: settings.disk_surface.intensity,
            glass: settings.frosted_glass,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Colors {
    pub canvas: u32,
    pub sidebar: u32,
    /// The floating panel, tabs and action bar over the backdrop.
    pub panel: u32,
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
    pub fn is_light(self) -> bool {
        self.canvas == LIGHT.canvas
    }
    pub fn on_accent(self) -> u32 {
        if self.is_light() {
            0xffffff
        } else {
            self.canvas
        }
    }
    /// What a floating panel is painted with. On glass the blurred backdrop
    /// shows through, but never so much that text loses its contrast.
    pub fn plate(self, glass: bool) -> Color {
        if !glass || self.contrast() {
            return rgb(self.panel);
        }
        rgba((self.panel << 8) | 0xb8)
    }
    /// The rim of a floating panel. Glass catches the light at its edge.
    pub fn rim(self, glass: bool) -> Color {
        if glass && !self.contrast() && !self.is_light() {
            rgba(0xffffff26)
        } else {
            rgb(self.border)
        }
    }
    /// A fill on such a panel. On glass it lightens or darkens what is there,
    /// where an opaque color would cover the glass again. Menus and dialogs
    /// float over text and stay opaque.
    pub fn fill(self, value: u32) -> Color {
        if !pattern().glass || self.contrast() {
            return rgb(value);
        }
        let light = self.is_light();
        rgba(if value == self.panel || value == self.sidebar {
            0
        } else if value == self.surface {
            if light { 0xffffff8c } else { 0xffffff0a }
        } else if value == self.elevated {
            if light { 0xffffff66 } else { 0xffffff12 }
        } else if value == self.hover {
            if light { 0x00000012 } else { 0xffffff17 }
        } else if value == self.selected {
            if light { 0x00000024 } else { 0xffffff26 }
        } else {
            (value << 8) | 0xff
        })
    }
    pub fn accent_hover(self) -> u32 {
        // Light-mode white text needs a darker hover fill; dark-mode text
        // needs the opposite. Don't change the text's brightness with it.
        let toward = if self.is_light() { 0 } else { 0xffffff };
        let mix = |shift: u32| {
            let from = (self.accent >> shift) & 0xff;
            let to = (toward >> shift) & 0xff;
            ((from * 92 + to * 8 + 50) / 100) << shift
        };
        mix(16) | mix(8) | mix(0)
    }
}

// Hover, selection and lines are neutral grays: only the accent and the states
// have a hue. Semantic names mirror the Pen variables. Do not reuse the
// warm action colour for warnings or for irreversible confirmation.
const DARK: Colors = Colors {
    canvas: 0x101115,
    sidebar: 0x17181e,
    panel: 0x17181e,
    surface: 0x1b1c23,
    elevated: 0x262628,
    hover: 0x2a2a2c,
    active: 0x392822,
    border: 0x323234,
    strong: 0x48484b,
    soft: 0x29292b,
    selected: 0x3a3a3d,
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
    canvas: 0xedf1f6,
    sidebar: 0xf0f0f2,
    panel: 0xf8f8f9,
    surface: 0xffffff,
    elevated: 0xebebed,
    hover: 0xe2e2e4,
    active: 0xffe3d5,
    border: 0xc3c3c7,
    strong: 0x8f8f95,
    soft: 0xdbdbde,
    selected: 0xd3d3d6,
    peach: 0x984516,
    lavender: 0x7043bd,
    blue: 0x345abf,
    primary: 0x0a1220,
    secondary: 0x334155,
    muted: 0x4b5b72,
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
    panel: 0x000000,
    surface: 0x0a0a0a,
    elevated: 0x141414,
    hover: 0x222222,
    active: 0x142748,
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

pub(super) const fn palette(theme: Theme, accent: AccentColor) -> Colors {
    let (base, tokens) = match theme {
        Theme::HighContrast => return CONTRAST,
        Theme::Light => (
            LIGHT,
            match accent {
                AccentColor::Orange => return LIGHT,
                AccentColor::Blue => (0x245bab, 0xe3eeff, 0xe6efff),
                AccentColor::Teal => (0x09685d, 0xdff2ed, 0xe0f4f1),
                AccentColor::Violet => (0x6240a6, 0xefe7ff, 0xf1ebff),
                AccentColor::Slate => (0x47556e, 0xe5eaf3, 0xe8eef6),
            },
        ),
        Theme::Dark | Theme::System => (
            DARK,
            match accent {
                AccentColor::Orange => return DARK,
                AccentColor::Blue => (0x8ab7ff, 0x253447, 0x212e42),
                AccentColor::Teal => (0x65d5c8, 0x203834, 0x1d3330),
                AccentColor::Violet => (0xc6afff, 0x342c48, 0x302844),
                AccentColor::Slate => (0xc2cbe0, 0x2e333e, 0x292f3b),
            },
        ),
    };
    Colors {
        accent: tokens.0,
        active: tokens.1,
        accent_soft: tokens.2,
        ..base
    }
}

// Like FONT_SCALE, appearance is local to the single UI thread. Each shell,
// route and portal construction resolves the same live theme before creating
// any child views, including virtualized rows mounted after a scroll.
thread_local! {
    static APPEARANCE: Cell<(Colors, Pattern)> = const { Cell::new((DARK, Pattern::INITIAL)) };
}

pub(super) fn configure(theme: Theme, pattern: Pattern, accent: AccentColor) {
    APPEARANCE.set((palette(theme, accent), pattern));
}

pub(super) fn pattern() -> Pattern {
    APPEARANCE.get().1
}

pub(super) fn colors() -> Colors {
    APPEARANCE.get().0
}

/// The icon, the elements of it to draw, and the color.
type Artwork = (&'static str, u16, u32);

thread_local! {
    // SvgData carries a unique source identity; reusing the same parsed
    // source lets ZGX's raster cache share pixels across every mount.
    static ICON_CACHE: RefCell<HashMap<Artwork, Arc<SvgData>>> =
        RefCell::new(HashMap::new());
}

/// An icon in a button moves when the pointer reaches the button, see
/// `motion/lively.rs`.
pub(super) fn icon(name: &str, color: u32, size: f32) -> View {
    let geometry = icons::geometry(name);
    let face = div()
        .size(size, size)
        .shrink_0()
        .pointer_events(false)
        .accessible_hidden();
    let layer = |elements: u16| {
        svg("", artwork(geometry, elements, color))
            .absolute()
            .top(0.)
            .left(0.)
            .size(size, size)
            .pointer_events(false)
            .accessible_hidden()
    };
    let Some((phase, mount)) = crate::motion::lively::playing() else {
        return face.relative().child(layer(u16::MAX));
    };
    let mut face = face.relative().on_mount(mount);
    let parts = crate::motion::lively::parts(name);
    let moving = parts
        .iter()
        .flat_map(|part| part.elements)
        .fold(0_u16, |mask, element| mask | 1 << element);
    if elements(geometry).count() > moving.count_ones() as usize {
        face = face.child(layer(!moving));
    }
    for part in parts {
        let mask = part.elements.iter().fold(0, |mask, at| mask | 1 << at);
        let (phase, at) = (phase.clone(), part.at);
        face = face.child(layer(mask).reactive_style(move || {
            let t = phase.get();
            if t > 0. {
                at(t, size / 24.)
            } else {
                Styles::new()
            }
        }));
    }
    face
}

/// The elements of a Lucide icon, in the order they are drawn.
fn elements(geometry: &'static str) -> impl Iterator<Item = &'static str> {
    geometry.split_inclusive("/>")
}

/// `chosen` has a bit for every element to draw.
fn artwork(geometry: &'static str, chosen: u16, color: u32) -> Arc<SvgData> {
    ICON_CACHE.with(|cache| {
        let mut cache = cache.borrow_mut();
        if let Some(existing) = cache.get(&(geometry, chosen, color)) {
            return Arc::clone(existing);
        }
        let drawn: String = elements(geometry)
            .enumerate()
            .filter(|(at, _)| chosen & 1 << (*at).min(15) != 0)
            .map(|(_, element)| element)
            .collect();
        let xml = format!(
            r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="#{color:06x}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">{drawn}</svg>"##
        );
        let data = Arc::new(SvgData::new(xml.into_bytes()).expect("built-in Lucide icon"));
        cache.insert((geometry, chosen, color), Arc::clone(&data));
        data
    })
}

/// Titles follow the same live interface-font preference as body text.
pub(super) fn heading(label: impl Into<String>, size: f64) -> View {
    text(label.into())
        .font_family(tok::FONT_SANS)
        .text_size(scaled_font(size))
        .font_weight(600)
        .text_color(rgb(colors().primary))
        .letter_spacing(if size >= 30. { -1. } else { -0.4 })
}

pub(super) fn mono(label: impl Into<String>, size: f64, color: u32) -> View {
    text(label.into())
        .font_family(tok::FONT_MONO)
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
    let face = button()
        .flex_row()
        .items_center()
        .justify_center()
        .gap(space::RELATED)
        .min_h(scaled_font(32.).max(40.))
        .px(space::PANEL)
        .py(space::TIGHT)
        .bg(c.fill(bg))
        .text_color(rgb(fg))
        .font_weight(600)
        .text_size(scaled_font(14.))
        .rounded(9.)
        .border(1.)
        .border_color(rgb(edge))
        .hover(move |s| {
            if accent {
                s.bg(rgb(c.accent_hover()))
                    .border_color(rgb(c.accent_hover()))
            } else {
                s.bg(c.fill(c.hover)).border_color(rgb(c.strong))
            }
        })
        .active(move |s| s.bg(c.fill(if accent { c.accent_hover() } else { c.selected })))
        .focus(move |s| {
            s.outline(2., rgb(if accent { fg } else { c.accent }))
                .outline_offset(-2.)
        })
        .disabled_style(|s| s.opacity(0.58))
        .accessible_label(label);
    crate::motion::press(face)
}

/// Irreversible confirmations have a stable warning color. An appearance
/// preset can change the review button, but never the execution gate.
pub(super) fn danger_control(label: impl Into<String>) -> View {
    let c = colors();
    let fg = c.on_accent();
    control(label, false)
        .bg(rgb(c.danger))
        .text_color(rgb(fg))
        .border_color(rgb(c.danger))
        .hover(move |s| s.bg(rgb(c.danger)).border_color(rgb(fg)))
        .active(move |s| s.bg(rgb(c.danger)).border_color(rgb(fg)))
        .focus(move |s| s.outline(2., rgb(fg)).outline_offset(-2.))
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
pub(crate) fn contrast_ratio(a: u32, b: u32) -> f64 {
    let light = |value: u32| {
        let linear = |shift: u32| {
            let s = f64::from((value >> shift) & 0xff) / 255.;
            if s <= 0.04045 {
                s / 12.92
            } else {
                ((s + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * linear(16) + 0.7152 * linear(8) + 0.0722 * linear(0)
    };
    let (a, b) = (light(a), light(b));
    (a.max(b) + 0.05) / (a.min(b) + 0.05)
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
        let colors = palette(Theme::Dark, AccentColor::Orange);
        assert_eq!(colors.accent, 0xff8054);
        assert_eq!(colors.on_accent(), 0x101115);
        for color in [colors.accent, colors.safe, colors.caution, colors.danger] {
            assert_ne!(color, colors.on_accent());
        }
    }

    #[test]
    fn icons_keep_every_element_when_a_part_of_them_moves() {
        for name in [
            "trash-2",
            "globe",
            "puzzle",
            "blocks",
            "crosshair",
            "layout-grid",
            "zap",
            "wrench",
            "scan-line",
            "archive-restore",
            "history",
            "settings",
            "house",
            "refresh-cw",
            "circle-question-mark",
            "download",
            "sparkles",
            "file-cog",
        ] {
            let drawn = elements(icons::geometry(name)).collect::<Vec<_>>();
            assert!(drawn.len() <= 12, "{name}");
            assert!(
                drawn
                    .iter()
                    .all(|e| e.trim_start().starts_with('<') && e.ends_with("/>"))
            );
            let mut moving: Vec<usize> = Vec::new();
            for part in crate::motion::lively::parts(name) {
                if part.elements.len() < 12 {
                    assert!(part.elements.iter().all(|at| *at < drawn.len()), "{name}");
                }
                moving.extend(part.elements);
            }
            let count = moving.len();
            moving.sort_unstable();
            moving.dedup();
            assert_eq!(moving.len(), count, "{name} draws an element twice");
        }
    }

    #[test]
    fn every_preset_keeps_readable_actions_rows_and_semantic_states() {
        for theme in [Theme::Dark, Theme::Light, Theme::HighContrast] {
            let base = palette(theme, AccentColor::Orange);
            for accent in AccentColor::ALL {
                let c = palette(theme, accent);
                let check = |fg, bg, min| {
                    let ratio = contrast_ratio(fg, bg);
                    assert!(
                        ratio >= min,
                        "{theme:?} {accent:?}: {fg:06x} on {bg:06x}: {ratio}"
                    );
                };
                check(c.on_accent(), c.accent, 4.5);
                check(c.on_accent(), c.accent_hover(), 4.5);
                check(c.on_accent(), c.danger, 4.5);
                check(c.accent, c.sidebar, 4.5);
                check(c.accent, c.active, 4.5);
                check(c.accent, c.selected, 3.);
                check(c.accent, c.accent_soft, 4.5);
                for fill in [
                    c.canvas, c.panel, c.surface, c.elevated, c.sidebar, c.hover, c.active,
                    c.selected,
                ] {
                    check(c.primary, fill, 4.5);
                    check(c.secondary, fill, 4.5);
                    check(c.muted, fill, 3.);
                }
                // Highlights are gray, whatever the accent is.
                for fill in [c.hover, c.selected] {
                    let [r, g, b] = [16, 8, 0].map(|shift| (fill >> shift) & 0xff);
                    assert!(r.max(g).max(b) - r.min(g).min(b) <= 4, "{fill:06x}");
                }
                assert_eq!(
                    [c.safe, c.caution, c.danger],
                    [base.safe, base.caution, base.danger]
                );
                assert_eq!(
                    [c.safe_soft, c.caution_soft, c.danger_soft],
                    [base.safe_soft, base.caution_soft, base.danger_soft]
                );
                if theme == Theme::HighContrast {
                    assert_eq!(c, base);
                }
            }
        }
    }

    #[test]
    fn text_stays_readable_on_glass_over_the_brightest_part_of_the_sunrise() {
        // The undiluted inks of the backdrop; a real blur mixes in the canvas.
        for (theme, inks) in [
            (Theme::Dark, [0x101115, 0xf2662c, 0xffa26e]),
            (Theme::Light, [0xedf1f6, 0xffb48c, 0xff8450]),
        ] {
            let c = palette(theme, AccentColor::Orange);
            let tint = c.plate(true);
            let alpha = f32::from(tint.3) / 255.;
            assert!(alpha < 1.);
            for ink in inks {
                let mix = |shift: u32| {
                    let over = ((c.panel >> shift) & 0xff) as f32;
                    let under = ((ink >> shift) & 0xff) as f32;
                    ((over * alpha + under * (1. - alpha)).round() as u32) << shift
                };
                let seen = mix(16) | mix(8) | mix(0);
                assert!(contrast_ratio(c.primary, seen) >= 7., "{seen:06x}");
                assert!(contrast_ratio(c.secondary, seen) >= 4.5, "{seen:06x}");
                assert!(contrast_ratio(c.muted, seen) >= 3., "{seen:06x}");
                assert!(contrast_ratio(c.accent, seen) >= 3., "{seen:06x}");
            }
        }
        let c = palette(Theme::HighContrast, AccentColor::Orange);
        assert_eq!(c.plate(true), rgb(c.panel));
    }

    #[test]
    fn light_theme_keeps_defined_surfaces_and_borders() {
        let c = palette(Theme::Light, AccentColor::Orange);
        assert!(
            contrast_ratio(c.border, c.surface) >= 1.5,
            "light border must separate cards from surfaces"
        );
        assert!(
            contrast_ratio(c.border, c.canvas) >= 1.35,
            "light border must separate surfaces from the canvas"
        );
        assert!(
            contrast_ratio(c.primary, c.canvas) >= 12.,
            "light theme ink must stay sharp, not washed out"
        );
        assert_ne!(c.canvas, c.surface);
    }

    #[test]
    fn contrast_removes_decorative_noise_and_preserves_boundaries() {
        let c = palette(Theme::HighContrast, AccentColor::Orange);
        assert!(c.contrast());
        assert_eq!(c.border, 0xffffff);
        assert_eq!(c.on_accent(), 0);
        assert_ne!(c.accent, c.on_accent());
    }
}
