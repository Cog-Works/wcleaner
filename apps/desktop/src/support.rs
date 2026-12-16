//! Operator-reviewed diagnostics. Preparation and persistence are local
//! background jobs, and a stale control cannot approve another snapshot.
use super::{DesktopExec, desktop_history_database, scaled_font};
use crate::precision::{colors, space};
use std::{path::PathBuf, sync::Arc};
use wcleaner_core::resources::{tr, trf};
use wcleaner_diagnostics::{
    DiagnosticApplication, DiagnosticInput, DiagnosticSystem, PreparedDiagnosticExport,
    prepare_export, support_sections, write_approved_export,
};
use zgx::{compose::prelude::*, reactive::Signal};

#[derive(Clone, PartialEq)]
pub(super) enum State {
    Idle,
    Preparing,
    Review(Arc<PreparedDiagnosticExport>),
    Writing,
    Written(String),
    Failed(String),
}

pub(super) struct Review {
    pub state: Signal<State>,
    pub scroll: Signal<f32>,
}

impl Review {
    pub(super) fn panel(
        &self,
        current: &State,
        exec: Option<&DesktopExec>,
        language: &str,
    ) -> View {
        let exec = exec.cloned();
        let state = self.state.clone();
        let body = column()
            .w_full()
            .gap(space::RELATED)
            .text_color(rgb(colors().primary));
        match current {
            State::Idle => {
                let offset = self.scroll.clone();
                body.child(
                    action(language, "diagnostics.prepare")
                        .disabled(exec.is_none())
                        .on_click(move || {
                            if let Some(exec) = &exec
                                && state.with_untracked(|s| matches!(s, State::Idle))
                            {
                                offset.set(0.);
                                queue(exec, &state, State::Preparing, prepare);
                            }
                        }),
                )
            }
            State::Preparing | State::Writing => {
                let key = if matches!(current, State::Preparing) {
                    "diagnostics.preparing"
                } else {
                    "diagnostics.writing"
                };
                body.child(text(tr(language, key)).text_size(scaled_font(12.)))
            }
            State::Review(snapshot) => {
                let reviewed = snapshot.clone();
                let discard = snapshot.clone();
                let discard_state = state.clone();
                body.child(
                    text(tr(language, "diagnostics.review-note")).text_size(scaled_font(12.)),
                )
                .child(
                    scroll(self.scroll.clone())
                        .w_full()
                        .h(260.)
                        .scrollbar(true)
                        .child(text(snapshot.review_text.clone()).text_size(scaled_font(11.))),
                )
                .child(
                    row()
                        .gap(space::RELATED)
                        .flex_wrap()
                        .child(
                            action(language, "diagnostics.write-reviewed")
                                .disabled(exec.is_none())
                                .on_click(move || {
                                    if let Some(exec) = &exec
                                        && is_current(&state, &reviewed)
                                    {
                                        let reviewed = reviewed.clone();
                                        queue(exec, &state, State::Writing, move || {
                                            write(&reviewed)
                                        });
                                    }
                                }),
                        )
                        .child(action(language, "diagnostics.discard").on_click(move || {
                            if is_current(&discard_state, &discard) {
                                discard_state.set(State::Idle);
                            }
                        })),
                )
            }
            State::Written(detail) | State::Failed(detail) => {
                let key = if matches!(current, State::Written(_)) {
                    "diagnostics.written"
                } else {
                    "diagnostics.failed"
                };
                body.child(text(trf(language, key, &[detail])).text_size(scaled_font(12.)))
                    .child(action(language, "diagnostics.dismiss").on_click(move || {
                        if state
                            .with_untracked(|s| matches!(s, State::Written(_) | State::Failed(_)))
                        {
                            state.set(State::Idle);
                        }
                    }))
            }
        }
    }
}

fn action(language: &str, key: &str) -> View {
    crate::precision::action(tr(language, key))
}

fn is_current(state: &Signal<State>, expected: &Arc<PreparedDiagnosticExport>) -> bool {
    state.with_untracked(|s| matches!(s, State::Review(actual) if Arc::ptr_eq(actual, expected)))
}

fn queue(
    exec: &DesktopExec,
    state: &Signal<State>,
    busy: State,
    work: impl FnOnce() -> Result<State, String> + Send + 'static,
) {
    state.set(busy);
    match exec.pool.spawn(work) {
        Ok(job) => {
            let state = state.clone();
            exec.tasks.spawn(async move {
                state.set(match job.await {
                    Ok(Ok(done)) => done,
                    Ok(Err(error)) => State::Failed(error),
                    Err(error) => State::Failed(error.to_string()),
                });
            });
        }
        Err(error) => {
            state.set(State::Failed(error.to_string()));
        }
    }
}

fn prepare() -> Result<State, String> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let sections =
        support_sections(&desktop_history_database(), None).map_err(|error| error.to_string())?;
    let prepared = prepare_export(DiagnosticInput {
        export_id: format!("diagnostics-{}-{}", now.as_nanos(), std::process::id()),
        generated_epoch_seconds: now.as_secs(),
        application: DiagnosticApplication {
            name: "wcleaner".into(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            commit: None,
        },
        system: DiagnosticSystem {
            os_product: std::env::var("OS").unwrap_or_else(|_| "Windows".into()),
            os_version: "desktop".into(),
            os_build: wcleaner_windows::os_build_number().unwrap_or(0),
            architecture: std::env::consts::ARCH.to_string(),
            machine_name: std::env::var("COMPUTERNAME").ok(),
        },
        user_names: std::env::var("USERNAME").into_iter().collect(),
        sections,
    })
    .map_err(|error| error.to_string())?;
    Ok(State::Review(Arc::new(prepared)))
}

fn write(snapshot: &PreparedDiagnosticExport) -> Result<State, String> {
    let path = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("WCleaner")
        .join("exports")
        .join(format!("{}.json", snapshot.export.export_id));
    write_approved_export(&path, snapshot, &snapshot.approval()).map_err(|e| e.to_string())?;
    Ok(State::Written(path.display().to_string()))
}
