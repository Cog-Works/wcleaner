//! The sunrise behind the setup window. It is low before the installation,
//! breathes while something is going on, and is up when WCleaner is ready.
//! It says nothing about how far the installation is.
use crate::{HEIGHT, Step, WIDTH, install::Found};
use std::{f32::consts::TAU, sync::Arc};
use wcleaner_sunrise::{Inks, Picture, channels};
use zgx::{
    compose::{TaskRunner, TaskToken, prelude::*},
    frame::FrameClock,
    image::{Decoding, ImageData},
    reactive::Signal,
    theme::Themes,
};

/// How much the picture is taller than the window, above and below it.
const ABOVE: f32 = 240.;
const BELOW: f32 = 64.;

/// Where the top of the sun is, in points from the top of the window.
fn horizon(step: &Step) -> f32 {
    match step {
        Step::Done => 212.,
        Step::Working | Step::Standard => 340.,
        Step::Start(Found::Nothing | Found::Older(_) | Found::Same) => 404.,
        Step::Start(_) | Step::Stopped(_) => 456.,
    }
}

fn picture(scale: f32) -> Option<Arc<ImageData>> {
    let scale = scale.clamp(0.5, 8.);
    let picture = Picture {
        width: (WIDTH * scale).round() as u32,
        height: ((ABOVE + HEIGHT + BELOW) * scale).round() as u32,
        below: BELOW,
        scale,
        inks: Inks {
            base: channels(0x101115),
            middle: channels(0xf2662c),
            outer: channels(0xb8390c),
            horizon: channels(0xffa26e),
            grid: 0.16,
        },
    };
    let kept = ImageData::kept(
        picture.width,
        picture.height,
        Arc::from(picture.to_bytes()),
        |bytes| {
            Picture::from_bytes(bytes)
                .map(|picture| picture.draw().into())
                .ok_or_else(|| "not a sunrise".into())
        },
    )
    .ok()?;
    kept.set_decoding(Decoding::Sync);
    Some(Arc::new(kept))
}

pub fn sunrise(cx: &mut Context, step: Signal<Step>) -> View {
    let scale = cx.state(1_f32);
    // Begins below its place, so that opening setup is a small sunrise.
    let at = cx.state(HEIGHT - 20.);
    let system = Themes::of(&cx.runtime());
    let contrast = system.clone();
    let services = cx
        .try_service::<FrameClock>()
        .zip(cx.try_service::<TaskRunner>());
    let sun = at.clone();
    let mut task: Option<TaskToken> = None;
    cx.retain(cx.runtime().effect(move || {
        let step = step.get();
        let goal = horizon(&step);
        let busy = matches!(step, Step::Working | Step::Standard);
        let preferences = system.system_preferences();
        drop(task.take());
        let still = preferences.reduced_motion || preferences.increased_contrast;
        let Some((clock, runner)) = services.as_ref().filter(|_| !still) else {
            sun.set(goal);
            return;
        };
        let (clock, sun) = (clock.clone(), sun.clone());
        task = Some(runner.spawn(Box::pin(async move {
            let mut last = zgx::clock::now();
            let mut phase = 0.;
            loop {
                let now = clock.next().max_rate(60.).await.time;
                let passed = now.saturating_duration_since(last).as_secs_f32().min(0.1);
                last = now;
                let goal = if busy {
                    phase = (phase + passed / 3.2) % 1.;
                    goal + 16. * (phase * TAU).sin()
                } else {
                    goal
                };
                let current = sun.with_untracked(|at| *at);
                let next = current + (goal - current) * (1. - (-passed / 0.42).exp());
                if !busy && (goal - next).abs() < 0.3 {
                    sun.set(goal);
                    break;
                }
                sun.set(next);
            }
        })));
    }));
    let runtime = cx.runtime();
    let measured = scale.clone();
    let layer = div()
        .absolute()
        .top(0.)
        .left(0.)
        .w_full()
        .h_full()
        .overflow_hidden()
        .pointer_events(false)
        .accessible_hidden()
        .on_mount(move |node| {
            if let Some(size) = node.observe_size() {
                let watched = node.clone();
                node.retain(runtime.effect(move || {
                    size.get();
                    // Another display can have another scale.
                    if let Some(scene) = watched.scene() {
                        let current = scene.borrow().pixel_scale();
                        if measured.with_untracked(|scale| *scale != current) {
                            measured.set(current);
                        }
                    }
                }));
            }
        });
    layer.child(switch(
        move || {
            (
                scale.get().to_bits(),
                contrast.system_preferences().increased_contrast,
            )
        },
        move |(scale, contrast), _| {
            let scale = f32::from_bits(scale);
            if contrast {
                return div().absolute().w_full().h_full().bg(rgb(0));
            }
            let Some(data) = picture(scale) else {
                return div().hidden();
            };
            let at = at.clone();
            image("", data)
                .absolute()
                .top(0.)
                .left(0.)
                .size(WIDTH, ABOVE + HEIGHT + BELOW)
                .object_fit(ObjectFit::Fill)
                .reactive_style(move || {
                    let up = at.get() - (ABOVE + HEIGHT - wcleaner_sunrise::HEIGHT);
                    // Whole pixels keep the dots crisp.
                    Styles::new().translate(0., (up * scale).round() / scale)
                })
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::install::Outcome;

    #[test]
    fn the_picture_always_covers_the_window() {
        for step in [
            Step::Start(Found::Nothing),
            Step::Start(Found::Running),
            Step::Working,
            Step::Done,
            Step::Stopped(Outcome::Refused),
        ] {
            for at in [horizon(&step) - 16., horizon(&step) + 16., HEIGHT - 20.] {
                let top = at - (ABOVE + HEIGHT - wcleaner_sunrise::HEIGHT);
                assert!(top <= 0., "{step:?}");
                assert!(top + ABOVE + HEIGHT + BELOW >= HEIGHT, "{step:?}");
            }
        }
    }
}
