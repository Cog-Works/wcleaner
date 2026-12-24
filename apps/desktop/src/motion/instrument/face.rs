//! The halftone ring of Junk Files, one arc of fine dots per file, and the
//! reticle of Hunter Mode (a vector port of Pen's reticle.js, 400 point box).
use super::Sector;
use crate::precision::{Colors, Pattern, PatternMode, colors};
use std::f32::consts::{FRAC_PI_2, TAU};
use zgx::{compose::prelude::*, scene::Rect};

const KINDS: [u32; 4] = [0xf26a35, 0x14b0b8, 0x8a62ee, 0xbf8b00];
const KINDS_LIGHT: [u32; 4] = [0xd94e1f, 0x0e7fa6, 0x7a4fd0, 0xa87800];

/// The color of a kind of file, in the ring and in every legend next to it.
pub(crate) fn kind_color(kind: usize) -> u32 {
    let c = colors();
    if c.contrast() {
        c.primary
    } else if c.is_light() {
        KINDS_LIGHT[kind % KINDS_LIGHT.len()]
    } else {
        KINDS[kind % KINDS.len()]
    }
}

pub(super) fn idle_color() -> u32 {
    let c = colors();
    if c.contrast() {
        0x666666
    } else if c.is_light() {
        0xa3aec0
    } else {
        0x5a5d6e
    }
}

pub(super) fn mix(from: u32, to: u32, amount: f32) -> u32 {
    [16, 8, 0].into_iter().fold(0, |out, shift| {
        let channel = |color: u32| ((color >> shift) & 255) as f32;
        let value = channel(from) * (1. - amount) + channel(to) * amount;
        out | ((value.round() as u32) << shift)
    })
}

fn circle(c: f32, r: f32) -> Path {
    Path::ellipse(Rect::new(c - r, c - r, 2. * r, 2. * r)).expect("bounded instrument ring")
}

fn stroke(canvas: &mut Canvas, path: Path, color: u32, width: f32) {
    canvas.stroke(
        path,
        rgb(color),
        Stroke {
            width,
            ..Stroke::default()
        },
    );
}

fn ticks(canvas: &mut Canvas, center: f32, scale: f32, c: Colors) {
    let mut ordinary = Path::builder();
    let mut index = Path::builder();
    for i in 0..120 {
        let major = i % 10 == 0;
        let path = if major { &mut index } else { &mut ordinary };
        let inside = if major { 168. } else { 178. };
        let (x, y) = (i as f32 * TAU / 120.).sin_cos();
        path.move_to(center + inside * scale * x, center - inside * scale * y)
            .line_to(center + 184. * scale * x, center - 184. * scale * y);
    }
    let (ink, mark) = if c.contrast() {
        (0xffffff, 0xffffff)
    } else {
        (0x62636d, c.accent)
    };
    let width = 1.5 * scale;
    stroke(canvas, ordinary.build().expect("bounded ticks"), ink, width);
    stroke(canvas, index.build().expect("bounded marks"), mark, width);
}

pub(super) fn target(diameter: f32, c: Colors) -> Canvas {
    let mut out = Canvas::new();
    let s = diameter / 400.;
    for i in 0..4 {
        let ink = if c.contrast() {
            c.primary
        } else if i == 0 {
            c.accent
        } else if c.canvas > 0x888888 {
            c.strong
        } else {
            0x3d3d46
        };
        stroke(
            &mut out,
            circle(diameter * 0.5, s * (55. + 39. * i as f32)),
            ink,
            s * if i == 0 { 2. } else { 1. },
        );
    }
    ticks(&mut out, diameter * 0.5, s, c);
    out
}

/// The ring runs from here to the edge of the drawing.
pub(super) const INNER: f32 = 0.6;
const MARGIN: f32 = 2.;
/// Enough for a 4 px grid at the usual size. A larger ring gets a wider grid,
/// so neither the static picture nor the dust grows with the display.
const ACROSS: f32 = 120.;

pub(super) fn radius(diameter: f32) -> f32 {
    (diameter * 0.5 - MARGIN).max(1.)
}

/// One halftone dot. Positions are from the center of the ring.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct Dot {
    pub x: f32,
    pub y: f32,
    pub r: f32,
    /// Position in the list of sectors, not in the inventory.
    pub sector: usize,
    /// How far along its own arc, from zero to one.
    pub along: f32,
    pub rim: bool,
}

/// Stable noise from a position. Files and paths are never a random seed.
pub(super) fn noise(x: f32, y: f32, seed: f32) -> f32 {
    let v = (x * 127.1 + y * 311.7 + seed * 74.7).sin() * 43_758.547;
    v - v.floor()
}

pub(super) fn dots(diameter: f32, sectors: &[Sector], pattern: Pattern) -> Vec<Dot> {
    let ring = radius(diameter);
    let spacing = if pattern.mode == PatternMode::Bayer4 {
        6.
    } else {
        4.
    };
    let step = (spacing * (diameter / ACROSS / 4.).max(1.)).max(1.);
    let size = step * 0.43 * (0.7 + 0.3 * f32::from(pattern.intensity.min(100)) / 72.);
    let half = (ring / step).ceil() as i32;
    let mut out = Vec::new();
    if sectors.is_empty() {
        return out;
    }
    for row in -half..half {
        for col in -half..half {
            let (mut x, mut y) = ((col as f32 + 0.5) * step, (row as f32 + 0.5) * step);
            if pattern.mode == PatternMode::Stipple {
                let shift = |seed| (noise(x, y, seed) - 0.5) * step * 0.8;
                (x, y) = (x + shift(3.), y + shift(4.));
            }
            let distance = x.hypot(y);
            let depth = (distance / ring - INNER) / (1. - INNER);
            if !(0.0..=1.0).contains(&depth) {
                continue;
            }
            let angle = x.atan2(-y).rem_euclid(TAU);
            let index = sectors.partition_point(|sector| sector.end <= angle);
            let Some(sector) = sectors.get(index) else {
                continue;
            };
            let span = sector.end - sector.start;
            let gap = 2.6_f32.min(span * distance * 0.2);
            let edge = (angle - sector.start).min(sector.end - angle) * distance;
            if sectors.len() > 1 && edge < gap {
                continue;
            }
            let r = size * (0.97 * (-(depth / 0.62).powf(2.1)).exp()).sqrt();
            if r < 0.3 {
                continue;
            }
            out.push(Dot {
                x,
                y,
                r,
                sector: index,
                along: (angle - sector.start) / span,
                rim: depth < 0.07,
            });
        }
    }
    out
}

/// Files of one kind share a hue. Small steps in lightness and a gap keep
/// neighbours apart.
pub(super) fn ink(kind: usize, index: usize, rim: bool) -> u32 {
    let light = colors().is_light();
    let lift = if rim {
        if light { 0.2 } else { 0.4 }
    } else {
        [0., 0.14, 0.07][index % 3]
    };
    mix(kind_color(kind), 0xffffff, lift)
}

pub(super) fn put(out: &mut Canvas, x: f32, y: f32, r: f32, color: impl Into<Brush>) {
    if let Ok(path) = Path::ellipse(Rect::new(x - r, y - r, 2. * r, 2. * r)) {
        out.fill(path, color);
    }
}

fn arc(sector: &Sector, diameter: f32) -> Path {
    let mut path = Path::builder();
    let middle = radius(diameter) * (1. + INNER) * 0.5;
    path.arc(
        Point::new(diameter * 0.5, diameter * 0.5),
        middle,
        sector.start - FRAC_PI_2,
        sector.end - sector.start,
    );
    path.build().expect("bounded file sector")
}

fn band(diameter: f32) -> Stroke {
    Stroke {
        width: radius(diameter) * (1. - INNER),
        ..Stroke::default()
    }
}

/// `paint` returns a file's color, or `None` for one that isn't drawn here.
pub(super) fn ring(
    diameter: f32,
    sectors: &[Sector],
    dots: &[Dot],
    solid: bool,
    paint: impl Fn(&Sector, bool) -> Option<(u32, bool)>,
) -> Canvas {
    let mut out = Canvas::new();
    let center = diameter * 0.5;
    if solid {
        for sector in sectors {
            let Some((color, _)) = paint(sector, false) else {
                continue;
            };
            let gap = 0.012_f32.min((sector.end - sector.start) * 0.2);
            let inset = Sector {
                start: sector.start + gap,
                end: sector.end - gap,
                ..sector.clone()
            };
            let inset = if sectors.len() > 1 { &inset } else { sector };
            out.stroke(arc(inset, diameter), rgb(color), band(diameter));
        }
        return out;
    }
    for dot in dots {
        if let Some((color, on)) = paint(&sectors[dot.sector], dot.rim) {
            let r = if on { dot.r } else { dot.r * 0.72 };
            put(&mut out, center + dot.x, center + dot.y, r, rgb(color));
        }
    }
    out
}

// The pointer only invalidates this one small highlight, not the dots.
pub(super) fn highlight(diameter: f32, sector: Option<&Sector>) -> Canvas {
    let mut out = Canvas::new();
    if let Some(sector) = sector {
        out.stroke(
            arc(sector, diameter),
            rgba((colors().primary << 8) | 0x2b),
            band(diameter),
        );
    }
    out
}
