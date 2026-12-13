#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::{rc::Rc, time::Duration};
use wcleaner_core::{AccountScope, InstallEntry, InstallKind, RegistryView};
use zgx::compose::prelude::*;
use zgx::frame::FrameClock;
use zgx::reactive::Signal;
use zgx_desktop::{Application, WindowOptions};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    let entries = Rc::new(inventory_entries());

    Application::new()
        .window(WindowOptions {
            title: "WCleaner".into(),
            width: 1120.,
            height: 720.,
            ..Default::default()
        })
        .run(move |cx| {
            let smoke = std::env::args().any(|arg| arg == "--smoke-test");
            let offset = cx.ui.signal(0.);
            let view = cx.render(
                row()
                    .w_full()
                    .h_full()
                    .child(module_navigation())
                    .child(inventory_list(entries.clone(), offset.clone())),
            );
            if smoke {
                let scene = cx.ui.scene.clone();
                let semantics = cx.ui.semantics.clone();
                cx.on_closed(move || {
                    if let Some(node) = view.find("inventory-list") {
                        println!("SMOKE inventory_bounds {:?}", scene.borrow().bounds(node));
                        println!(
                            "SMOKE inventory_semantics {:?}",
                            semantics.borrow().get(node)
                        );
                    } else {
                        println!("SMOKE inventory-list node missing");
                    }
                });
                let window = cx.window.clone();
                let frames = cx.frames.clone();
                let offset = offset.clone();
                cx.tasks.spawn(async move {
                    zgx::timer::sleep(Duration::from_millis(500)).await;
                    let memory_before = wcleaner_windows::current_process_memory_usage().ok();
                    let measurement = measure_scrolling_frames(&frames, offset, 2.5).await;
                    let memory_after = wcleaner_windows::current_process_memory_usage().ok();
                    println!(
                        "SMOKE frames={} fps={:.1} max_frame_gap_ms={:.2}",
                        measurement.frames,
                        measurement.frames_per_second,
                        measurement.max_frame_gap_ms
                    );
                    if let (Some(before), Some(after)) = (memory_before, memory_after) {
                        println!(
                            "SMOKE memory_before_bytes={} memory_after_bytes={} peak_bytes={}",
                            before.working_set_bytes,
                            after.working_set_bytes,
                            after.peak_working_set_bytes
                        );
                    }
                    window.close();
                });
            }
        })
}

struct FrameMeasurement {
    frames: usize,
    frames_per_second: f64,
    max_frame_gap_ms: f64,
}

async fn measure_scrolling_frames(
    frames: &FrameClock,
    offset: Signal<f32>,
    seconds: f64,
) -> FrameMeasurement {
    let first = frames.next().await;
    let mut last = first;
    let mut count = 0usize;
    let mut max_gap = std::time::Duration::ZERO;
    while (last.time - first.time).as_secs_f64() < seconds {
        let frame = frames.next().await;
        max_gap = max_gap.max(frame.time - last.time);
        count += 1;
        offset.set((count % 10_000) as f32 * 44.);
        last = frame;
    }
    let elapsed = (last.time - first.time).as_secs_f64().max(0.001);
    FrameMeasurement {
        frames: count,
        frames_per_second: count as f64 / elapsed,
        max_frame_gap_ms: max_gap.as_secs_f64() * 1000.,
    }
}

fn inventory_entries() -> Vec<InstallEntry> {
    if let Some(rows) = std::env::args().find_map(|arg| {
        arg.strip_prefix("--fixture-rows=")
            .and_then(|value| value.parse::<usize>().ok())
    }) {
        return (0..rows)
            .map(|index| InstallEntry {
                stable_id: format!("fixture-{index}"),
                display_name: format!("Fixture Program {index:05}"),
                version: Some("1.0".into()),
                publisher: Some("Fixture Publisher".into()),
                install_location: Some(r"C:\Program Files\Fixture".into()),
                uninstall_command: None,
                quiet_uninstall_command: None,
                registry_key: None,
                product_id: Some(format!("{{FIXTURE-{index:05}}}")),
                owner_sid: None,
                registry_view: Some(RegistryView::X64),
                account_scope: AccountScope::Machine,
                kind: InstallKind::Exe,
                size_bytes: Some(1024),
                system_component: false,
                hidden: false,
            })
            .collect();
    }
    wcleaner_windows::discover_desktop_installs().unwrap_or_default()
}

fn module_navigation() -> View {
    column()
        .w(220.)
        .h_full()
        .p(16.)
        .gap(8.)
        .bg(rgb(0x101820))
        .text_color(rgb(0xf4f7fa))
        .child(text("WCleaner").text_size(24.))
        .child(text("Programs").text_size(15.))
        .child(text("Forced removal").text_size(15.))
        .child(text("Windows apps").text_size(15.))
        .child(text("Browser extensions").text_size(15.))
        .child(text("Traced programs").text_size(15.))
        .child(text("Tools").text_size(15.))
}

fn inventory_list(entries: Rc<Vec<InstallEntry>>, offset: Signal<f32>) -> View {
    let count = entries.len();
    let row_entries = entries.clone();
    column()
        .w_full()
        .h_full()
        .p(16.)
        .gap(12.)
        .child(text("Installed programs").text_size(24.))
        .child(text(format!("{count} entries discovered")))
        .child(
            virtual_list(
                offset,
                44.,
                4,
                move || count,
                |index| index,
                move |_, index, _| {
                    let entry = &row_entries[index];
                    row()
                        .w_full()
                        .h_full()
                        .px(12.)
                        .items_center()
                        .gap(12.)
                        .child(text(entry.display_name.clone()).w(320.))
                        .child(text(entry.version.clone().unwrap_or_default()).w(120.))
                        .child(text(entry.publisher.clone().unwrap_or_default()).w_full())
                },
            )
            .w_full()
            .h_full()
            .keyboard_navigation(true)
            .id("inventory-list"),
        )
}
