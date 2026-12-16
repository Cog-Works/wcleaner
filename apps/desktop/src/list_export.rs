//! User-initiated list exports. The snapshot is bound to the button that
//! opened the dialog; changing filters cannot silently change its contents.
use std::{rc::Rc, sync::Arc};

use super::{DesktopExec, scaled_font, spawn_desktop_operation};
use wcleaner_core::resources::{tr, trf};
use wcleaner_exporters::InventoryExportFormat as Format;
pub(super) use wcleaner_exporters::list::Snapshot;
use zgx::compose::prelude::*;

pub(super) fn controls(exec: Rc<DesktopExec>, snapshot: Snapshot, language: &str) -> View {
    let mut controls = row().gap(4.).items_center().flex_wrap();
    let title = match snapshot {
        Snapshot::Programs(_, _) => {
            let visible = exec.export_visible_columns.clone();
            let label = if visible.get() {
                "export.visible"
            } else {
                "export.standard"
            };
            controls = controls.child(
                button()
                    .px(8.)
                    .py(4.)
                    .child(text(tr(language, label)).text_size(scaled_font(12.)))
                    .on_click(move || {
                        visible.set(!visible.with_untracked(|value| *value));
                    }),
            );
            "export.programs"
        }
        Snapshot::Traces(_) => {
            controls =
                controls.child(text(tr(language, "export.traces")).text_size(scaled_font(12.)));
            "export.traces"
        }
    };
    let snapshot = Arc::new(snapshot);
    for (format, extension) in [
        (Format::Txt, "txt"),
        (Format::Html, "html"),
        (Format::Xls, "xls"),
    ] {
        let exec = exec.clone();
        let snapshot = snapshot.clone();
        let language = language.to_owned();
        controls = controls.child(
            button()
                .px(8.)
                .py(4.)
                .disabled(snapshot.row_count() == 0 || exec.running.get())
                .child(text(extension.to_ascii_uppercase()).text_size(scaled_font(12.)))
                .on_click(move || {
                    let tasks = exec.tasks.clone();
                    let exec = exec.clone();
                    let snapshot = snapshot.clone();
                    let language = language.clone();
                    tasks.spawn(async move {
                        let caption = tr(&language, title);
                        let options = zgx_desktop::FileDialogOptions::new(caption.clone())
                            .file_name(format!("wcleaner-list.{extension}"))
                            .filter(zgx_desktop::FileFilter::new(
                                extension.to_ascii_uppercase(),
                                [extension],
                            ));
                        let path = match exec.dialogs.save_file(options).await {
                            Ok(Some(path)) => path,
                            Ok(None) => return,
                            Err(error) => {
                                exec.status.set(trf(
                                    &language,
                                    "export.failed",
                                    &[&error.to_string()],
                                ));
                                return;
                            }
                        };
                        if !path
                            .extension()
                            .is_some_and(|ext| ext.eq_ignore_ascii_case(extension))
                        {
                            exec.status
                                .set(trf(&language, "export.extension", &[extension]));
                            return;
                        }
                        spawn_desktop_operation(
                            &exec,
                            caption,
                            move || {
                                wcleaner_exporters::write_new_report(
                                    &path,
                                    &snapshot.render(format),
                                )
                                .map_err(|error| {
                                    trf(&language, "export.failed", &[&error.to_string()])
                                })?;
                                Ok(trf(
                                    &language,
                                    "export.saved",
                                    &[
                                        &snapshot.row_count().to_string(),
                                        &path.display().to_string(),
                                    ],
                                ))
                            },
                            |_| {},
                        );
                    });
                }),
        );
    }
    controls
}
