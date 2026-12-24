//! What the action bar and its Actions menu offer on each page. Both are
//! projections of the page's own state: every entry checks the live selection,
//! approval and worker again before it does anything.
use super::*;
use precision::{Action, Feedback, action_bar, action_palette, bar_button, phrase};

#[derive(Clone)]
pub(crate) struct ActionUi {
    pub shell: precision::Shell,
    pub exec: Option<Rc<DesktopExec>>,
    pub armed: Signal<Option<String>>,
    pub refresh: Rc<dyn Fn()>,
    /// The last result that the page itself already showed. Closing that page
    /// must not bring it up a second time.
    pub told: Rc<RefCell<String>>,
}

/// Progress of the shared inventory pipeline. The action bar shows it, so it
/// doesn't also need a notice above the page.
pub(crate) fn routine_status(status: &str) -> bool {
    status.starts_with("Inventory refreshed incrementally: ")
        || ["en", "de"]
            .iter()
            .any(|language| status == tr(language, "status.inventory-loading"))
}

impl ActionUi {
    fn route(&self) -> DesktopModule {
        if self.shell.synthetic {
            DesktopModule::Programs
        } else {
            self.shell.module.get()
        }
    }

    pub(crate) fn bar(&self) -> View {
        let watch = self.clone();
        let ui = self.clone();
        zgx::compose::switch_keeping_focus(
            move || {
                let shell = &watch.shell;
                let work = watch.exec.as_ref().map(|exec| {
                    (
                        exec.running.get(),
                        exec.bulk.revision.get(),
                        exec.cleanup.revision.get(),
                        exec.cleanup.selection.get(),
                    )
                });
                (
                    watch.route(),
                    (shell.theme.get(), shell.pattern.get(), shell.accent.get()),
                    shell.status.get(),
                    shell.query.get().to_lowercase(),
                    shell.data.with(|data| data.revision),
                    shell.inventory_view.get(),
                    shell.focused_program.get(),
                    work,
                )
            },
            move |(route, (theme, pattern, accent), status, ..), _| {
                precision::configure(theme, pattern, accent);
                ui.draw(&route, &status)
            },
        )
        .w_full()
        .flex_row()
        .justify_center()
        .shrink_0()
    }

    fn draw(&self, route: &DesktopModule, status: &str) -> View {
        let language = &*self.shell.language;
        let (mut summary, mut buttons) = match (route, &self.exec) {
            (DesktopModule::Programs, Some(exec)) => {
                programs::bulk::bar(exec, &self.shell.query, &self.armed, language)
            }
            (DesktopModule::JunkFiles, Some(exec)) => precision_cleanup::bar(exec, language),
            _ => Default::default(),
        };
        if summary.is_empty() && routine_status(status) {
            summary = status.to_owned();
        }
        if buttons.is_empty() && !matches!(route, DesktopModule::Settings) {
            let refresh = self.refresh.clone();
            let mut button =
                bar_button(phrase(language, "Refresh", "Aktualisieren"), &["F5"], true)
                    .id("bar-refresh")
                    .on_click(move || refresh());
            button = match &self.exec {
                Some(exec) => {
                    let busy = exec.running.clone();
                    button.disabled_when(move || busy.get())
                }
                None => button.disabled(true),
            };
            buttons.push(button);
        }
        if summary.is_empty() {
            summary = precision::module_name(route, language);
        }
        // The junk receipt and the list of uninstalled programs say it already.
        let told = summary == status
            || *route == DesktopModule::JunkFiles
                && self
                    .exec
                    .as_ref()
                    .is_some_and(|exec| exec.cleanup.shows_status(status, language));
        if told {
            status.clone_into(&mut self.told.borrow_mut());
        }
        let known = *self.told.borrow() == status;
        let feedback = (!status.is_empty() && !routine_status(status) && !known).then(|| {
            let status_line = self.shell.status.clone();
            Feedback {
                message: status.to_owned(),
                dismiss: Rc::new(move || {
                    status_line.set(String::new());
                }),
            }
        });
        action_bar(
            summary,
            self.shell.actions_open.clone(),
            language,
            buttons,
            feedback,
        )
    }

    /// The menu is built once, when it opens.
    pub(crate) fn palette(&self) -> View {
        let open = self.shell.actions_open.clone();
        let watch = self.clone();
        let ui = self.clone();
        switch(
            move || open.get().then(|| watch.shell.theme.get()),
            move |shown, _| {
                let Some(theme) = shown else {
                    return div().hidden();
                };
                let shell = &ui.shell;
                precision::configure(
                    theme,
                    shell.pattern.with_untracked(|v| *v),
                    shell.accent.with_untracked(|v| *v),
                );
                action_palette(&shell.language, shell.actions_open.clone(), ui.menu())
            },
        )
    }

    fn menu(&self) -> Vec<Action> {
        let language = &*self.shell.language;
        let route = if self.shell.synthetic {
            DesktopModule::Programs
        } else {
            self.shell.module.with_untracked(Clone::clone)
        };
        let mut menu = match (&route, &self.exec) {
            (DesktopModule::Programs, Some(exec)) => {
                programs::bulk::menu(exec, &self.shell.query, &self.armed, language)
            }
            (DesktopModule::JunkFiles, Some(exec)) => precision_cleanup::menu(exec, language),
            _ => Vec::new(),
        };
        if self.exec.is_some() {
            let refresh = self.refresh.clone();
            menu.push(
                Action::new(
                    "refresh-cw",
                    phrase(language, "Refresh", "Aktualisieren"),
                    move || refresh(),
                )
                .keys(&["F5"]),
            );
        }
        if !self.shell.synthetic {
            for (module, glyph, label) in [
                (
                    DesktopModule::Home,
                    "house",
                    phrase(language, "Go to Home", "Zum Start").to_owned(),
                ),
                (
                    DesktopModule::Settings,
                    "settings",
                    tr(language, "nav.settings"),
                ),
            ] {
                if module == route {
                    continue;
                }
                let target = self.shell.module.clone();
                menu.push(Action::new(glyph, label, move || {
                    target.set(module.clone());
                }));
            }
        }
        let help = self.shell.help_open.clone();
        menu.push(
            Action::new(
                "circle-question-mark",
                phrase(language, "Help & shortcuts", "Hilfe & Tastenkürzel"),
                move || {
                    help.set(true);
                },
            )
            .keys(&["F1"]),
        );
        menu
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_operation_result_is_not_followed_by_refresh_counts() {
        let join =
            |refresh: &str| combine_operation_refresh_status(Some("3 deleted."), refresh.into());
        assert_eq!(join(""), "3 deleted.");
        assert_eq!(
            join(
                "Inventory refreshed incrementally: +0 added, ~0 changed, -0 removed, 9 unchanged"
            ),
            "3 deleted."
        );
        assert_eq!(join(&tr("de", "status.inventory-loading")), "3 deleted.");
        assert_eq!(join("Discovery failed"), "3 deleted. Discovery failed");
    }

    #[test]
    fn only_pipeline_progress_is_routine() {
        for language in ["en", "de"] {
            assert!(routine_status(&tr(language, "status.inventory-loading")));
        }
        assert!(routine_status(
            "Inventory refreshed incrementally: 2 unchanged"
        ));
        assert!(!routine_status(""));
        assert!(!routine_status("Cleanup failed; Inventory refreshed"));
    }
}
