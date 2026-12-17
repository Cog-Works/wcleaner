//! Desktop-facing product update workflow.
//!
//! The desktop never interprets update metadata as install authority and
//! never executes an installer itself. It delegates every check, staging,
//! install, schedule, and recovery operation to the sibling CLI through fixed
//! argv vectors. The CLI then performs the signed-manifest verification,
//! package hashing, Authenticode pinning, journal, and rollback logic shared
//! with scripted operation. Update state shown here is informational until
//! the CLI revalidates it during the explicitly confirmed operation.

use super::{DesktopExec, run_trace_cli, scaled_font};
use crate::precision::{action, colors, space};
use std::ffi::OsString;
use wcleaner_core::resources::{tr, trf};
use zgx::{compose::prelude::*, reactive::Signal};

#[derive(Clone)]
pub(super) struct UpdateUi {
    pub state: Signal<UpdateState>,
    pub config_status: Signal<String>,
    pub expanded: Signal<bool>,
    pub manifest_url: Signal<String>,
    pub signer_thumbprint: Signal<String>,
    pub update_key_id: Signal<String>,
    pub update_verifying_key: Signal<String>,
}

#[derive(Clone, PartialEq)]
pub(super) enum UpdateState {
    Idle,
    Checking,
    CheckComplete(CheckResult),
    Downloading,
    Staged(StagedPackage),
    ReviewingInstall(StagedPackage),
    Installing,
    InstallLaunched(String),
    CheckingRecovery,
    RecoveryComplete(RecoveryReport),
    ReviewingRollback(RecoveryReport),
    Restoring,
    CheckingSchedule,
    Scheduling,
    ScheduleComplete(String),
    Failed(String),
}

impl UpdateState {
    fn busy(&self) -> bool {
        // InstallLaunched is a terminal in-session lock as well as a completed
        // CLI handoff: the detached installer may still be replacing files, so
        // this process must not start a concurrent recovery or second update.
        // Restarting the desktop is the explicit operator boundary before
        // recovery is evaluated again.
        matches!(
            self,
            Self::Checking
                | Self::Downloading
                | Self::Installing
                | Self::CheckingRecovery
                | Self::Restoring
                | Self::CheckingSchedule
                | Self::Scheduling
                | Self::InstallLaunched(_)
        )
    }
}

#[derive(Clone, PartialEq)]
pub(super) struct CheckResult {
    outcome: String,
    version: Option<String>,
    size_bytes: u64,
    cache_warning: Option<String>,
}

#[derive(Clone, PartialEq)]
pub(super) struct StagedPackage {
    version: String,
    size_bytes: u64,
    sha256: String,
    staged_path: String,
    signer_thumbprint: String,
}

#[derive(Clone, PartialEq)]
pub(super) struct RecoveryReport {
    outcome: String,
    detail: String,
    restart_required: bool,
    restore_available: bool,
}

#[derive(Clone)]
struct UpdateForm {
    manifest_url: String,
    signer_thumbprint: String,
    update_key_id: String,
    update_verifying_key: String,
}

impl UpdateForm {
    fn empty(&self) -> bool {
        self.manifest_url.is_empty()
            && self.signer_thumbprint.is_empty()
            && self.update_key_id.is_empty()
            && self.update_verifying_key.is_empty()
    }

    fn complete(&self) -> bool {
        !self.manifest_url.is_empty()
            && !self.signer_thumbprint.is_empty()
            && !self.update_key_id.is_empty()
            && !self.update_verifying_key.is_empty()
    }
}

impl UpdateUi {
    fn form(&self) -> UpdateForm {
        UpdateForm {
            manifest_url: self
                .manifest_url
                .with_untracked(|value| value.trim().to_string()),
            signer_thumbprint: self
                .signer_thumbprint
                .with_untracked(|value| value.trim().to_ascii_lowercase()),
            update_key_id: self
                .update_key_id
                .with_untracked(|value| value.trim().to_string()),
            update_verifying_key: self
                .update_verifying_key
                .with_untracked(|value| value.trim().to_ascii_lowercase()),
        }
    }

    pub(super) fn panel(
        &self,
        current: &UpdateState,
        exec: Option<&DesktopExec>,
        language: &str,
    ) -> View {
        if !wcleaner_windows::standalone_updates_allowed() {
            return status_text(wcleaner_windows::STANDALONE_UPDATE_BLOCKED.to_owned());
        }
        let mut panel = column()
            .w_full()
            .gap(space::GROUP)
            .text_color(rgb(colors().primary));
        let expanded = self.expanded.with_untracked(|value| *value);
        let expanded_signal = self.expanded.clone();
        let toggle_key = if expanded {
            "updates.toggle-hide"
        } else {
            "updates.toggle-show"
        };
        panel = panel.child(
            row()
                .gap(space::RELATED)
                .items_center()
                .flex_wrap()
                .child(text(tr(language, "updates.heading")).text_size(scaled_font(15.)))
                .child(update_button(tr(language, toggle_key), false, move || {
                    let current = expanded_signal.with_untracked(|value| *value);
                    expanded_signal.set(!current);
                })),
        );
        if !expanded {
            return panel;
        }

        panel = panel
            .child(text(tr(language, "updates.intro")).text_size(scaled_font(12.)))
            .child(input_row(
                tr(language, "updates.manifest-label"),
                self.manifest_url.clone(),
                430.,
            ))
            .child(
                row()
                    .gap(space::RELATED)
                    .flex_wrap()
                    .child(input_row(
                        tr(language, "updates.signer-label"),
                        self.signer_thumbprint.clone(),
                        250.,
                    ))
                    .child(input_row(
                        tr(language, "updates.key-id-label"),
                        self.update_key_id.clone(),
                        160.,
                    )),
            )
            .child(input_row(
                tr(language, "updates.verifying-key-label"),
                self.update_verifying_key.clone(),
                430.,
            ));

        let busy = current.busy();
        let exec_available = exec.is_some();
        let save_ui = self.clone();
        let save_language = language.to_string();
        let check_ui = self.clone();
        let check_language = language.to_string();
        let check_exec = exec.cloned();
        let enable_ui = self.clone();
        let enable_language = language.to_string();
        let enable_exec = exec.cloned();
        let disable_ui = self.clone();
        let disable_language = language.to_string();
        let disable_exec = exec.cloned();
        let schedule_status_ui = self.clone();
        let schedule_status_language = language.to_string();
        let schedule_status_exec = exec.cloned();
        let recovery_ui = self.clone();
        let recovery_exec = exec.cloned();

        panel = panel.child(
            row()
                .gap(space::RELATED)
                .flex_wrap()
                .child(update_button(
                    tr(language, "updates.save-settings"),
                    busy,
                    move || save_form(&save_ui, &save_language),
                ))
                .child(update_button(
                    tr(language, "updates.check-now"),
                    busy || !exec_available,
                    move || {
                        if let Some(exec) = &check_exec {
                            start_check(check_ui.clone(), exec, &check_language);
                        }
                    },
                ))
                .child(update_button(
                    tr(language, "updates.enable-schedule"),
                    busy || !exec_available,
                    move || {
                        if let Some(exec) = &enable_exec {
                            start_schedule(enable_ui.clone(), exec, &enable_language, true);
                        }
                    },
                ))
                .child(update_button(
                    tr(language, "updates.disable-schedule"),
                    busy || !exec_available,
                    move || {
                        if let Some(exec) = &disable_exec {
                            start_schedule(disable_ui.clone(), exec, &disable_language, false);
                        }
                    },
                ))
                .child(update_button(
                    tr(language, "updates.schedule-status"),
                    busy || !exec_available,
                    move || {
                        if let Some(exec) = &schedule_status_exec {
                            start_schedule_status(
                                schedule_status_ui.clone(),
                                exec,
                                &schedule_status_language,
                            );
                        }
                    },
                ))
                .child(update_button(
                    tr(language, "updates.check-recovery"),
                    busy || !exec_available,
                    move || {
                        if let Some(exec) = &recovery_exec {
                            start_recovery_check(recovery_ui.clone(), exec);
                        }
                    },
                )),
        );

        let config_status = self.config_status.with_untracked(Clone::clone);
        if !config_status.is_empty() {
            panel = panel.child(text(config_status).text_size(scaled_font(12.)));
        }

        if exec.is_none() {
            panel =
                panel.child(text(tr(language, "updates.unavailable")).text_size(scaled_font(12.)));
        }

        panel.child(render_state(self, current, exec, language))
    }
}

fn input_row(label: String, value: Signal<String>, width: f32) -> View {
    // Stack each label over its field so long locales and 200% text do not
    // steal the edit box's usable width on a compact screen.
    column()
        .w_full()
        .min_w(0.)
        .grow()
        .max_w(width + 150.)
        .gap(space::TIGHT)
        .child(
            text(label.clone())
                .text_wrap(true)
                .text_size(scaled_font(12.)),
        )
        .child(
            text_input(label, value)
                .w_full()
                .min_w(0.)
                .text_size(scaled_font(12.)),
        )
}

fn update_button(label: String, disabled: bool, on_click: impl FnMut() + 'static) -> View {
    action(label).disabled(disabled).on_click(on_click)
}

fn render_state(
    ui: &UpdateUi,
    current: &UpdateState,
    exec: Option<&DesktopExec>,
    language: &str,
) -> View {
    let mut body = column().w_full().gap(space::RELATED);
    match current {
        UpdateState::Idle => {}
        UpdateState::Checking => {
            body = body.child(status_text(tr(language, "updates.checking")));
        }
        UpdateState::CheckComplete(result) => {
            let message = match result.outcome.as_str() {
                "update_available" => trf(
                    language,
                    "updates.available",
                    &[
                        result.version.as_deref().unwrap_or("unknown"),
                        &result.size_bytes.to_string(),
                    ],
                ),
                "already_current" => trf(language, "updates.current", &[env!("CARGO_PKG_VERSION")]),
                _ => tr(language, "updates.no-suitable"),
            };
            body = body.child(status_text(message));
            if let Some(warning) = &result.cache_warning {
                body = body.child(status_text(trf(
                    language,
                    "updates.cache-warning",
                    &[warning],
                )));
            }
            if result.outcome == "update_available" {
                let ui = ui.clone();
                let exec = exec.cloned();
                let language_owned = language.to_string();
                body = body.child(update_button(
                    tr(language, "updates.download"),
                    exec.is_none(),
                    move || {
                        if let Some(exec) = &exec {
                            start_download(ui.clone(), exec, &language_owned);
                        }
                    },
                ));
            }
        }
        UpdateState::Downloading => {
            body = body.child(status_text(tr(language, "updates.downloading")));
        }
        UpdateState::Staged(staged) => {
            body = body.child(status_text(trf(
                language,
                "updates.staged",
                &[&staged.version],
            )));
            let state = ui.state.clone();
            let review = staged.clone();
            body = body.child(update_button(
                tr(language, "updates.review-install"),
                false,
                move || {
                    if state.with_untracked(|current| {
                        matches!(current, UpdateState::Staged(actual) if actual == &review)
                    }) {
                        state.set(UpdateState::ReviewingInstall(review.clone()));
                    }
                },
            ));
        }
        UpdateState::ReviewingInstall(staged) => {
            body = body
                .child(status_text(trf(
                    language,
                    "updates.install-warning",
                    &[&staged.version, &staged.sha256],
                )))
                .child(status_text(format!(
                    "{} · {} bytes",
                    staged.staged_path, staged.size_bytes
                )));
            let confirm_ui = ui.clone();
            let confirm_exec = exec.cloned();
            let confirm_language = language.to_string();
            let confirm = staged.clone();
            let cancel_state = ui.state.clone();
            let cancel = staged.clone();
            body = body.child(
                row()
                    .gap(space::RELATED)
                    .flex_wrap()
                    .child(update_button(
                        tr(language, "updates.confirm-install"),
                        exec.is_none(),
                        move || {
                            if let Some(exec) = &confirm_exec {
                                start_install(
                                    confirm_ui.clone(),
                                    exec,
                                    confirm.clone(),
                                    &confirm_language,
                                );
                            }
                        },
                    ))
                    .child(update_button(
                        tr(language, "updates.cancel-review"),
                        false,
                        move || {
                            if cancel_state.with_untracked(|current| {
                                matches!(current, UpdateState::ReviewingInstall(actual) if actual == &cancel)
                            }) {
                                cancel_state.set(UpdateState::Staged(cancel.clone()));
                            }
                        },
                    )),
            );
        }
        UpdateState::Installing => {
            body = body.child(status_text(tr(language, "updates.installing")));
        }
        UpdateState::InstallLaunched(version) => {
            body = body.child(status_text(trf(
                language,
                "updates.install-launched",
                &[version],
            )));
        }
        UpdateState::CheckingRecovery => {
            body = body.child(status_text(tr(language, "updates.recovery-checking")));
        }
        UpdateState::RecoveryComplete(report) => {
            body = body.child(status_text(if report.outcome == "no_pending_update" {
                tr(language, "updates.recovery-none")
            } else {
                trf(language, "updates.recovery-status", &[&report.detail])
            }));
            if report.restart_required {
                body = body.child(status_text(tr(language, "updates.recovery-restart")));
            }
            if report.restore_available {
                let state = ui.state.clone();
                let review = report.clone();
                body = body.child(update_button(
                    tr(language, "updates.review-rollback"),
                    false,
                    move || {
                        if state.with_untracked(|current| {
                            matches!(current, UpdateState::RecoveryComplete(actual) if actual == &review)
                        }) {
                            state.set(UpdateState::ReviewingRollback(review.clone()));
                        }
                    },
                ));
            }
        }
        UpdateState::ReviewingRollback(report) => {
            body = body
                .child(status_text(tr(language, "updates.rollback-warning")))
                .child(status_text(report.detail.clone()));
            let confirm_ui = ui.clone();
            let confirm_exec = exec.cloned();
            let cancel_state = ui.state.clone();
            let cancel = report.clone();
            body = body.child(
                row()
                    .gap(space::RELATED)
                    .flex_wrap()
                    .child(update_button(
                        tr(language, "updates.confirm-rollback"),
                        exec.is_none(),
                        move || {
                            if let Some(exec) = &confirm_exec {
                                start_restore(confirm_ui.clone(), exec);
                            }
                        },
                    ))
                    .child(update_button(
                        tr(language, "updates.cancel-review"),
                        false,
                        move || {
                            if cancel_state.with_untracked(|current| {
                                matches!(current, UpdateState::ReviewingRollback(actual) if actual == &cancel)
                            }) {
                                cancel_state.set(UpdateState::RecoveryComplete(cancel.clone()));
                            }
                        },
                    )),
            );
        }
        UpdateState::Restoring => {
            body = body.child(status_text(tr(language, "updates.restoring")));
        }
        UpdateState::CheckingSchedule => {
            body = body.child(status_text(tr(language, "updates.schedule-status-working")));
        }
        UpdateState::Scheduling => {
            body = body.child(status_text(tr(language, "updates.schedule-working")));
        }
        UpdateState::ScheduleComplete(detail) => {
            body = body.child(status_text(detail.clone()));
        }
        UpdateState::Failed(error) => {
            body = body.child(status_text(trf(language, "updates.failed", &[error])));
        }
    }
    body
}

fn status_text(message: String) -> View {
    text(message).text_size(scaled_font(12.))
}

fn validate_complete_form(form: &UpdateForm, language: &str) -> Result<(), String> {
    if !form.complete() {
        return Err(tr(language, "updates.incomplete"));
    }
    let mut settings = wcleaner_core::settings::load_settings();
    settings.update_manifest_url = form.manifest_url.clone();
    settings.update_signer_thumbprint = form.signer_thumbprint.clone();
    settings.update_key_id = form.update_key_id.clone();
    settings.update_verifying_key = form.update_verifying_key.clone();
    settings
        .validate()
        .map_err(|error| trf(language, "updates.settings-invalid", &[&error.to_string()]))
}

fn save_form(ui: &UpdateUi, language: &str) {
    let form = ui.form();
    let result = (|| {
        if !form.empty() && !form.complete() {
            return Err(tr(language, "updates.incomplete"));
        }
        let mut settings = wcleaner_core::settings::load_settings();
        if settings.update_checks_enabled && form.empty() {
            return Err(tr(language, "updates.clear-while-enabled"));
        }
        settings.update_manifest_url = form.manifest_url.clone();
        settings.update_signer_thumbprint = form.signer_thumbprint.clone();
        settings.update_key_id = form.update_key_id.clone();
        settings.update_verifying_key = form.update_verifying_key.clone();
        settings.validate()?;
        wcleaner_core::settings::save_settings(&settings).map_err(|error| error.to_string())
    })();
    ui.config_status.set(match result {
        Ok(()) => tr(language, "updates.saved"),
        Err(error) => trf(language, "updates.failed", &[&error]),
    });
}

fn start_check(ui: UpdateUi, exec: &DesktopExec, language: &str) {
    let form = ui.form();
    if let Err(error) = validate_complete_form(&form, language) {
        ui.state.set(UpdateState::Failed(error));
        return;
    }
    queue(&ui.state, UpdateState::Checking, exec, move || {
        let payload = run_update_cli(vec![
            OsString::from("update"),
            OsString::from("check"),
            OsString::from("--manifest"),
            OsString::from(&form.manifest_url),
            OsString::from("--signer-thumbprint"),
            OsString::from(&form.signer_thumbprint),
            OsString::from("--update-key-id"),
            OsString::from(&form.update_key_id),
            OsString::from("--update-verifying-key"),
            OsString::from(&form.update_verifying_key),
        ])?;
        parse_check_result(&payload)
    });
}

fn start_download(ui: UpdateUi, exec: &DesktopExec, language: &str) {
    let form = ui.form();
    if let Err(error) = validate_complete_form(&form, language) {
        ui.state.set(UpdateState::Failed(error));
        return;
    }
    queue(&ui.state, UpdateState::Downloading, exec, move || {
        let payload = run_update_cli(vec![
            OsString::from("update"),
            OsString::from("download"),
            OsString::from("--manifest"),
            OsString::from(&form.manifest_url),
            OsString::from("--signer-thumbprint"),
            OsString::from(&form.signer_thumbprint),
            OsString::from("--update-key-id"),
            OsString::from(&form.update_key_id),
            OsString::from("--update-verifying-key"),
            OsString::from(&form.update_verifying_key),
        ])?;
        if payload.get("outcome").and_then(|value| value.as_str()) != Some("staged_and_verified") {
            return Err("update download returned an unexpected outcome".to_string());
        }
        Ok(UpdateState::Staged(StagedPackage {
            version: required_string(&payload, "version")?,
            size_bytes: payload
                .get("size_bytes")
                .and_then(|value| value.as_u64())
                .ok_or_else(|| "update download omitted size_bytes".to_string())?,
            sha256: required_string(&payload, "sha256")?,
            staged_path: required_string(&payload, "staged_path")?,
            signer_thumbprint: form.signer_thumbprint.clone(),
        }))
    });
}

fn start_install(ui: UpdateUi, exec: &DesktopExec, staged: StagedPackage, language: &str) {
    if ui.form().signer_thumbprint != staged.signer_thumbprint {
        ui.state
            .set(UpdateState::Failed(tr(language, "updates.signer-changed")));
        return;
    }
    queue(&ui.state, UpdateState::Installing, exec, move || {
        let payload = run_update_cli(vec![
            OsString::from("update"),
            OsString::from("apply"),
            OsString::from("--staged-package"),
            OsString::from(&staged.staged_path),
            OsString::from("--expected-version"),
            OsString::from(&staged.version),
            OsString::from("--expected-sha256"),
            OsString::from(&staged.sha256),
            OsString::from("--confirm"),
            OsString::from("--signer-thumbprint"),
            OsString::from(&staged.signer_thumbprint),
        ])?;
        if payload.get("outcome").and_then(|value| value.as_str()) != Some("apply_launched") {
            return Err("update apply returned an unexpected outcome".to_string());
        }
        Ok(UpdateState::InstallLaunched(staged.version.clone()))
    });
}

fn start_recovery_check(ui: UpdateUi, exec: &DesktopExec) {
    queue(&ui.state, UpdateState::CheckingRecovery, exec, move || {
        let payload = run_update_cli(vec![OsString::from("update"), OsString::from("recover")])?;
        parse_recovery_report(&payload).map(UpdateState::RecoveryComplete)
    });
}

fn start_restore(ui: UpdateUi, exec: &DesktopExec) {
    queue(&ui.state, UpdateState::Restoring, exec, move || {
        let payload = run_update_cli(vec![
            OsString::from("update"),
            OsString::from("recover"),
            OsString::from("--restore"),
            OsString::from("--confirm"),
        ])?;
        parse_recovery_report(&payload).map(UpdateState::RecoveryComplete)
    });
}

fn start_schedule_status(ui: UpdateUi, exec: &DesktopExec, language: &str) {
    let language = language.to_string();
    queue(&ui.state, UpdateState::CheckingSchedule, exec, move || {
        let payload = run_update_cli(vec![
            OsString::from("update"),
            OsString::from("schedule"),
            OsString::from("status"),
        ])?;
        if payload.get("outcome").and_then(|value| value.as_str()) != Some("status") {
            return Err("update schedule status returned an unexpected outcome".to_string());
        }
        let enabled_key = if payload
            .get("enabled_in_settings")
            .and_then(|value| value.as_bool())
            .unwrap_or(false)
        {
            "updates.enabled"
        } else {
            "updates.disabled"
        };
        let task_key = if payload
            .get("task_registered")
            .and_then(|value| value.as_bool())
            .unwrap_or(false)
        {
            "updates.task-present"
        } else {
            "updates.task-missing"
        };
        Ok(UpdateState::ScheduleComplete(trf(
            &language,
            "updates.schedule-status-result",
            &[&tr(&language, enabled_key), &tr(&language, task_key)],
        )))
    });
}

fn start_schedule(ui: UpdateUi, exec: &DesktopExec, language: &str, enable: bool) {
    let language = language.to_string();
    if enable {
        let form = ui.form();
        if let Err(error) = validate_complete_form(&form, &language) {
            ui.state.set(UpdateState::Failed(error));
            return;
        }
        queue(&ui.state, UpdateState::Scheduling, exec, move || {
            let payload = run_update_cli(vec![
                OsString::from("update"),
                OsString::from("schedule"),
                OsString::from("enable"),
                OsString::from("--manifest"),
                OsString::from(&form.manifest_url),
                OsString::from("--signer-thumbprint"),
                OsString::from(&form.signer_thumbprint),
                OsString::from("--update-key-id"),
                OsString::from(&form.update_key_id),
                OsString::from("--update-verifying-key"),
                OsString::from(&form.update_verifying_key),
            ])?;
            if payload.get("outcome").and_then(|value| value.as_str()) != Some("scheduled") {
                return Err("update schedule enable returned an unexpected outcome".to_string());
            }
            Ok(UpdateState::ScheduleComplete(tr(
                &language,
                "updates.schedule-enabled",
            )))
        });
    } else {
        queue(&ui.state, UpdateState::Scheduling, exec, move || {
            let payload = run_update_cli(vec![
                OsString::from("update"),
                OsString::from("schedule"),
                OsString::from("disable"),
            ])?;
            if payload.get("outcome").and_then(|value| value.as_str()) != Some("disabled") {
                return Err("update schedule disable returned an unexpected outcome".to_string());
            }
            Ok(UpdateState::ScheduleComplete(tr(
                &language,
                "updates.schedule-disabled",
            )))
        });
    }
}

fn queue(
    state: &Signal<UpdateState>,
    busy: UpdateState,
    exec: &DesktopExec,
    work: impl FnOnce() -> Result<UpdateState, String> + Send + 'static,
) {
    if state.with_untracked(|current| current.busy()) {
        return;
    }
    state.set(busy);
    match exec.pool.spawn(work) {
        Ok(job) => {
            let state = state.clone();
            exec.tasks.spawn(async move {
                state.set(match job.await {
                    Ok(Ok(done)) => done,
                    Ok(Err(error)) => UpdateState::Failed(error),
                    Err(error) => UpdateState::Failed(error.to_string()),
                });
            });
        }
        Err(error) => {
            state.set(UpdateState::Failed(error.to_string()));
        }
    }
}

fn run_update_cli(arguments: Vec<OsString>) -> Result<serde_json::Value, String> {
    if !wcleaner_windows::standalone_updates_allowed() {
        return Err(wcleaner_windows::STANDALONE_UPDATE_BLOCKED.to_owned());
    }
    let stdout = run_trace_cli(&arguments)?;
    serde_json::from_slice(&stdout)
        .map_err(|error| format!("wcleaner-cli returned malformed update output: {error}"))
}

fn required_string(payload: &serde_json::Value, key: &str) -> Result<String, String> {
    payload
        .get(key)
        .and_then(|value| value.as_str())
        .map(str::to_string)
        .ok_or_else(|| format!("wcleaner-cli update output omitted {key}"))
}

fn parse_check_result(payload: &serde_json::Value) -> Result<UpdateState, String> {
    let outcome = required_string(payload, "outcome")?;
    let cache_warning = payload
        .get("update_notice_cache_warning")
        .and_then(|value| value.as_str())
        .map(str::to_string);
    let result = match outcome.as_str() {
        "update_available" => CheckResult {
            outcome,
            version: Some(required_string(payload, "version")?),
            size_bytes: payload
                .get("size_bytes")
                .and_then(|value| value.as_u64())
                .ok_or_else(|| "update check omitted size_bytes".to_string())?,
            cache_warning,
        },
        "already_current" | "no_suitable_package" => CheckResult {
            outcome,
            version: None,
            size_bytes: 0,
            cache_warning,
        },
        other => return Err(format!("update check returned unknown outcome {other}")),
    };
    Ok(UpdateState::CheckComplete(result))
}

fn parse_recovery_report(payload: &serde_json::Value) -> Result<RecoveryReport, String> {
    let outcome = required_string(payload, "outcome")?;
    if !matches!(
        outcome.as_str(),
        "no_pending_update"
            | "interrupted_upgrade_detected"
            | "restored"
            | "restored_with_warnings"
            | "restore_partially_deferred"
            | "upgrade_completed"
    ) {
        return Err(format!(
            "wcleaner-cli update recovery returned unexpected outcome {outcome}"
        ));
    }
    let array_len = |container: &serde_json::Value, key: &str| {
        container
            .get(key)
            .and_then(|value| value.as_array())
            .map_or(0, Vec::len)
    };
    // A plain recovery inspection nests the authenticated journal, while a
    // restore response projects the same arrays at the top level. Read both so
    // a desktop started after an earlier deferred restore still gives the same
    // restart prompt before the operator clicks restore again.
    let journal = payload.get("journal").unwrap_or(payload);
    let deferred = array_len(journal, "deferred_locked_files");
    let boot_replacements = array_len(journal, "pending_boot_replacements")
        .max(array_len(payload, "boot_replacements_scheduled"));
    let boot_deletions = array_len(journal, "pending_boot_deletions")
        .max(array_len(payload, "boot_deletions_scheduled"));
    let target = payload
        .get("target_version")
        .and_then(|value| value.as_str())
        .or_else(|| payload.get("version").and_then(|value| value.as_str()))
        .unwrap_or("unknown");
    let mut detail = format!("{outcome} · target {target}");
    if deferred + boot_replacements + boot_deletions > 0 {
        detail.push_str(&format!(
            " · deferred {deferred} · boot replacements {boot_replacements} · boot deletions {boot_deletions}"
        ));
    }
    if outcome == "restored_with_warnings" {
        let warnings = payload
            .get("acl_uncaptured")
            .and_then(|value| value.as_u64())
            .unwrap_or(0)
            + payload
                .get("acl_malformed")
                .and_then(|value| value.as_u64())
                .unwrap_or(0)
            + payload
                .get("time_malformed")
                .and_then(|value| value.as_u64())
                .unwrap_or(0)
            + payload
                .get("time_mismatch")
                .and_then(|value| value.as_u64())
                .unwrap_or(0);
        detail.push_str(&format!(" · fidelity warnings {warnings}"));
    }
    Ok(RecoveryReport {
        restore_available: matches!(
            outcome.as_str(),
            "interrupted_upgrade_detected" | "restore_partially_deferred"
        ),
        restart_required: boot_replacements + boot_deletions > 0,
        outcome,
        detail,
    })
}
