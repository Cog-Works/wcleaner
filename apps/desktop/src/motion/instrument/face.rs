//! Vector port of Pen's file-platter.js and reticle.js. Coordinates below
//! are the drawing's 448 / 400 point viewBoxes, not layout spacing.
use super::Sector;
use crate::precision::{Colors, Pattern, PatternMode, colors};
use std::f32::consts::{FRAC_PI_2, TAU};
use zgx::{compose::prelude::*, scene::Rect};

pub(crate) fn sector_color(index: usize, selected: bool) -> u32 {
    let c = colors();
    if c.contrast() {
        return if selected { c.primary } else { 0x666666 };
    }
    if !selected {
        return if c.canvas > 0x888888 {
            0xc9cbd1
        } else {
            0x44454e
        };
    }
    let palette = [0xff7848, 0xffb27d, 0xb9aaff, 0x839cff];
    palette[index % palette.len()]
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

fn ticks(canvas: &mut Canvas, center: f32, scale: f32, n: usize, contrast: bool) {
    let mut ordinary = Path::builder();
    let mut index = Path::builder();
    let hunter = n == 120;
    for i in 0..n {
        let major = i.is_multiple_of(n / 12);
        let path = if major { &mut index } else { &mut ordinary };
        let (inside, outside) = if hunter {
            (if major { 168. } else { 178. }, 184.)
        } else {
            (
                202.,
                if major {
                    214.
                } else if i % 5 == 0 {
                    211.
                } else {
                    206.
                },
            )
        };
        let (x, y) = (i as f32 * TAU / n as f32).sin_cos();
        path.move_to(center + inside * scale * x, center - inside * scale * y)
            .line_to(center + outside * scale * x, center - outside * scale * y);
    }
    let (ink, mark) = if contrast {
        (0xffffff, 0xffffff)
    } else if hunter {
        (0x62636d, 0xff8054)
    } else {
        (0x585a66, 0xb9bbc5)
    };
    stroke(
        canvas,
        ordinary.build().expect("bounded ticks"),
        ink,
        scale * if hunter { 1.5 } else { 1. },
    );
    stroke(
        canvas,
        index.build().expect("bounded marks"),
        mark,
        1.5 * scale,
    );
}

pub(super) fn target(diameter: f32, c: Colors) -> Canvas {
    let mut out = Canvas::new();
    let s = diameter / 400.;
    for i in 0..4 {
        let ink = if c.contrast() {
            c.primary
        } else if i == 0 {
            0xff8054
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
    ticks(&mut out, diameter * 0.5, s, 120, c.contrast());
    out
}

pub(super) fn bezel(diameter: f32, c: Colors) -> Canvas {
    let mut out = Canvas::new();
    let s = diameter / 448.;
    let center = diameter * 0.5;
    let neutral = c.contrast() || c.canvas > 0x888888;
    let outer = circle(center, 199. * s);
    out.fill(
        outer.clone(),
        rgb(if neutral { c.canvas } else { 0x101116 }),
    );
    stroke(
        &mut out,
        outer,
        if neutral { c.strong } else { 0x34343d },
        s,
    );
    ticks(&mut out, center, s, 180, c.contrast());
    out
}

fn alpha(pattern: Pattern, path: usize, base: f32) -> u32 {
    let k = match pattern.mode {
        PatternMode::Off => 1.,
        PatternMode::Bayer8 => base,
        PatternMode::Bayer4 => {
            if path.is_multiple_of(4) {
                1.
            } else {
                0.56
            }
        }
        PatternMode::Stipple => {
            if path.is_multiple_of(3) {
                0.32
            } else {
                0.8
            }
        }
    };
    (255. * (1. - (1. - k) * f32::from(pattern.intensity.min(100)) / 72.))
        .round()
        .clamp(0., 255.) as u32
}

// Each line is [radius, stroke, approximate block length, normal opacity].
const BANDS: [[f32; 4]; 8] = [
    [130., 1., 600., 0.7],
    [135., 3., 600., 0.95],
    [142., 6., 17., 0.5],
    [150., 6., 9., 0.66],
    [160., 9., 13., 0.85],
    [170., 8., 6., 0.87],
    [180., 8., 5., 0.94],
    [191., 10., 4., 1.],
];

#[derive(Clone, Copy)]
pub(super) struct Block {
    // Path coordinates: angle zero points right; sector zero points up.
    pub angle: f32,
    pub sweep: f32,
}

#[derive(Clone, Copy)]
pub(super) struct Ink {
    pub radius: f32,
    pub width: f32,
    pub color: u32,
    pub alpha: u32,
    stipple: bool,
}

impl Ink {
    pub fn stroke(self, out: &mut Canvas, center: Point, scale: f32, blocks: &[Block]) {
        let radius = self.radius * scale;
        let mut path = Path::builder();
        for &Block { angle, sweep } in blocks {
            let (sin, cos) = angle.sin_cos();
            path.move_to(center.x + radius * cos, center.y + radius * sin)
                .arc(center, radius, angle, sweep);
        }
        out.stroke(
            path.build().expect("bounded file sectors"),
            rgba((self.color << 8) | self.alpha),
            Stroke {
                width: self.width * scale,
                dash: if self.stipple {
                    vec![1.5 * scale, 2. * scale]
                } else {
                    Vec::new()
                },
                ..Stroke::default()
            },
        );
    }
}

pub(super) fn drawable(sector: &Sector, diameter: f32) -> bool {
    (sector.end - sector.start) * 191. * (diameter / 448.) >= 0.5
}

/// Walk the same visible clay-like tiles for interactive charts and receipts.
/// The texture ordinal advances even if the caller doesn't paint a group:
/// removing one slice cannot change the Bayer pattern of any other slice.
pub(super) fn for_each_track(
    diameter: f32,
    sectors: &[Sector],
    pattern: Pattern,
    selected: impl Fn(usize) -> bool,
    mut track: impl FnMut(&Sector, Ink, &[Block]),
) {
    let mut ordinal = 0;
    for sector in sectors.iter().filter(|sector| drawable(sector, diameter)) {
        let span = sector.end - sector.start;
        let color = sector_color(sector.index, selected(sector.index));
        let gap = 0.026_f32.min(span * 0.25);
        for (j, [r, width, block, opacity]) in BANDS.iter().copied().enumerate() {
            let blocks = (((span - gap) * r / block).round() as usize).max(1);
            let step = (span - gap) / blocks as f32;
            let sweep = step - if blocks == 1 { 0. } else { 1.6 / r };
            let mut groups = [Vec::new(), Vec::new()];
            for k in 0..blocks {
                let angle = sector.start + gap * 0.5 + step * k as f32 - FRAC_PI_2;
                let dim = usize::from(
                    (2..7).contains(&j) && (k * 37 + j * 19 + sector.index * 11) % 17 < 5,
                );
                groups[dim].push(Block { angle, sweep });
            }
            for (dim, blocks) in groups.into_iter().enumerate() {
                if blocks.is_empty() {
                    continue;
                }
                let a = alpha(pattern, ordinal, if dim == 0 { opacity } else { 0.28 });
                ordinal += 1;
                track(
                    sector,
                    Ink {
                        radius: r,
                        width,
                        color,
                        alpha: a,
                        stipple: pattern.mode == PatternMode::Stipple,
                    },
                    &blocks,
                );
            }
        }
    }
}

pub(super) fn tracks(diameter: f32, sectors: &[Sector], mask: &[bool], pattern: Pattern) -> Canvas {
    let mut out = Canvas::new();
    let center = Point::new(diameter * 0.5, diameter * 0.5);
    for_each_track(
        diameter,
        sectors,
        pattern,
        |index| mask.get(index) == Some(&true),
        |_, ink, blocks| ink.stroke(&mut out, center, diameter / 448., blocks),
    );
    out
}

// The pointer only invalidates this one small highlight, not the underlying
// sector geometry. A gap between bands belongs to the same row.
pub(super) fn highlight(diameter: f32, sector: Option<&Sector>) -> Canvas {
    let mut out = Canvas::new();
    if let Some(sector) = sector {
        let mut path = Path::builder();
        path.arc(
            Point::new(diameter * 0.5, diameter * 0.5),
            163. * diameter / 448.,
            sector.start - FRAC_PI_2,
            sector.end - sector.start,
        );
        out.stroke(
            path.build().expect("bounded selection arc"),
            rgba(0xffffff30),
            Stroke {
                width: 67. * diameter / 448.,
                ..Stroke::default()
            },
        );
    }
    out
}
