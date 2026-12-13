#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::rc::Rc;
use wcleaner_core::InstallEntry;
use zgx::compose::prelude::*;
use zgx::reactive::Signal;
use zgx_desktop::{Application, WindowOptions};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    let entries = Rc::new(wcleaner_windows::discover_desktop_installs().unwrap_or_default());

    Application::new()
        .window(WindowOptions {
            title: "WCleaner".into(),
            width: 1120.,
            height: 720.,
            ..Default::default()
        })
        .run(move |cx| {
            let offset = cx.ui.signal(0.);
            cx.render(
                row()
                    .w_full()
                    .h_full()
                    .child(module_navigation())
                    .child(inventory_list(entries.clone(), offset)),
            );
        })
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
            .keyboard_navigation(true),
        )
}
