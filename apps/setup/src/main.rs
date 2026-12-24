//! WCleaner's setup window. It looks like WCleaner and has no admin rights;
//! the installer it starts is the one Windows asks about.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod install;
mod sky;

use install::{Found, Outcome, VERSION};
use std::{cell::Cell, rc::Rc, sync::Arc, sync::mpsc};
use zgx::{
    compose::{prelude::*, switch_keeping_focus},
    reactive::Signal,
    scene::Color,
    semantics::Role,
    svg::SvgData,
    theme::{Theme, ThemeKind, tok},
};
use zgx_desktop::{Application, TaskSpawner, Titlebar, WindowHandle, WindowOptions};

pub(crate) const WIDTH: f32 = 720.;
pub(crate) const HEIGHT: f32 = 500.;
const CAPTION: f32 = 40.;

/// The dark colors of `apps/desktop/src/precision.rs`, and its high contrast.
#[derive(Clone, Copy, PartialEq)]
struct Colors {
    panel: Color,
    rim: Color,
    line: Color,
    primary: Color,
    secondary: Color,
    accent: Color,
    accent_hover: Color,
    on_accent: Color,
    quiet: Color,
    quiet_hover: Color,
    glass: bool,
}

fn colors(contrast: bool) -> Colors {
    if contrast {
        return Colors {
            panel: rgb(0),
            rim: rgb(0xffffff),
            line: rgb(0xffffff),
            primary: rgb(0xffffff),
            secondary: rgb(0xf0f0f0),
            accent: rgb(0x60a5fa),
            accent_hover: rgb(0x93c5fd),
            on_accent: rgb(0),
            quiet: rgb(0x141414),
            quiet_hover: rgb(0x414141),
            glass: false,
        };
    }
    Colors {
        panel: rgba(0x17181eb8),
        rim: rgba(0xffffff26),
        line: rgba(0xffffff1c),
        primary: rgb(0xf4f4f7),
        secondary: rgb(0xb6b7c2),
        accent: rgb(0xff8054),
        accent_hover: rgb(0xff9270),
        on_accent: rgb(0x101115),
        quiet: rgba(0xffffff17),
        quiet_hover: rgba(0xffffff2b),
        glass: true,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Step {
    Start(Found),
    Working,
    /// The installer's own pages are open.
    Standard,
    Done,
    Stopped(Outcome),
}

/// Heading, explanation, and the label of the button that goes on.
type Words = (String, String, Option<&'static str>);

#[derive(Clone)]
struct Setup {
    step: Signal<Step>,
    /// A line about the last thing that didn't work.
    note: Signal<String>,
    tasks: TaskSpawner,
    window: WindowHandle,
    german: bool,
}

impl Setup {
    fn say(&self, en: &'static str, de: &'static str) -> &'static str {
        if self.german { de } else { en }
    }

    /// Runs `work` on a thread of its own and hands its result to `then`.
    fn away<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> T + Send + 'static,
        then: impl FnOnce(T) + 'static,
    ) {
        let (sender, receiver) = mpsc::channel();
        std::thread::spawn(move || sender.send(work()));
        self.tasks.spawn(async move {
            loop {
                match receiver.try_recv() {
                    Ok(value) => {
                        then(value);
                        break;
                    }
                    Err(mpsc::TryRecvError::Disconnected) => break,
                    Err(mpsc::TryRecvError::Empty) => {}
                }
                zgx::timer::sleep(std::time::Duration::from_millis(60)).await;
            }
        });
    }

    /// After a canceled installation the page goes back to where it was.
    fn look(&self) {
        if !matches!(self.step.get(), Step::Start(_)) {
            self.step.set(Step::Start(Found::Nothing));
        }
        let setup = self.clone();
        self.away(install::look, move |found| {
            // Somebody may have pressed a button in the meantime.
            if !matches!(setup.step.get(), Step::Start(_)) {
                return;
            }
            let running = found == Found::Running;
            setup.step.set(Step::Start(found));
            if running {
                // It goes on by itself as soon as WCleaner is closed.
                let again = setup.clone();
                setup.tasks.spawn(async move {
                    zgx::timer::sleep(std::time::Duration::from_millis(900)).await;
                    again.look();
                });
            }
        });
    }

    fn install(&self, standard: bool) {
        if matches!(self.step.get(), Step::Working | Step::Standard | Step::Done) {
            return;
        }
        self.note.set(String::new());
        let before = self.step.get();
        self.step.set(if standard {
            Step::Standard
        } else {
            Step::Working
        });
        let setup = self.clone();
        let parameters = if standard { "" } else { install::QUIET };
        self.away(
            move || install::run(parameters),
            move |outcome| match outcome {
                Outcome::Installed => {
                    setup.step.set(Step::Done);
                }
                Outcome::Declined => {
                    setup.note.set(
                        setup
                            .say(
                                "Setup was canceled. Nothing was changed.",
                                "Setup wurde abgebrochen. Es wurde nichts geändert.",
                            )
                            .into(),
                    );
                    setup.step.set(before);
                    setup.look();
                }
                stopped => {
                    setup.step.set(Step::Stopped(stopped));
                }
            },
        );
    }

    fn launch(&self) {
        match install::launch() {
            Ok(()) => self.window.close(),
            Err(error) => {
                self.note.set(format!(
                    "{} {error}",
                    self.say(
                        "WCleaner didn't start. Open it from the Start menu.",
                        "WCleaner ist nicht gestartet. Öffnen Sie es über das Startmenü.",
                    )
                ));
            }
        }
    }

    fn words(&self, step: &Step) -> Words {
        let keeps = self.say(
            "Your settings and history stay.",
            "Ihre Einstellungen und der Verlauf bleiben erhalten.",
        );
        let words = |heading: &str, text: String, go| (heading.to_owned(), text, go);
        match step {
            Step::Start(Found::Nothing) => words(
                self.say("Install WCleaner", "WCleaner installieren"),
                self.say(
                    "Remove programs completely, clear junk files and see what starts with Windows.",
                    "Programme vollständig entfernen, Junk-Dateien löschen und sehen, was mit Windows startet.",
                )
                .into(),
                Some(self.say("Install", "Installieren")),
            ),
            Step::Start(Found::Older(version)) => words(
                self.say("Update WCleaner", "WCleaner aktualisieren"),
                format!(
                    "{} {keeps}",
                    if self.german {
                        format!("Von Version {version} auf {VERSION}.")
                    } else {
                        format!("From version {version} to {VERSION}.")
                    }
                ),
                Some(self.say("Update", "Aktualisieren")),
            ),
            Step::Start(Found::Same) => words(
                self.say("WCleaner is already here", "WCleaner ist schon da"),
                format!(
                    "{} {keeps}",
                    self.say(
                        "Installing it again replaces its files.",
                        "Eine erneute Installation ersetzt die Dateien.",
                    )
                ),
                Some(self.say("Install again", "Erneut installieren")),
            ),
            Step::Start(Found::Newer(version)) => words(
                self.say("You have a newer version", "Sie haben eine neuere Version"),
                if self.german {
                    format!("Installiert ist {version}, dieses Setup enthält {VERSION}. Es wird nichts geändert.")
                } else {
                    format!("{version} is installed, and this setup has {VERSION}. Nothing will be changed.")
                },
                None,
            ),
            Step::Start(Found::OtherEdition) => words(
                self.say("Remove the older edition first", "Entfernen Sie zuerst die ältere Ausgabe"),
                self.say(
                    "WCleaner was installed here with a different installer. Uninstall it in Windows Settings > Apps, then open this setup again.",
                    "WCleaner wurde hier mit einem anderen Installationsprogramm installiert. Deinstallieren Sie es unter Windows-Einstellungen > Apps und öffnen Sie dieses Setup erneut.",
                )
                .into(),
                None,
            ),
            Step::Start(Found::Running) => words(
                self.say("Close WCleaner to go on", "Schließen Sie WCleaner"),
                self.say(
                    "WCleaner is open, so its files can't be replaced. Setup continues here as soon as it is closed.",
                    "WCleaner ist geöffnet, daher können die Dateien nicht ersetzt werden. Sobald es geschlossen ist, geht es hier weiter.",
                )
                .into(),
                None,
            ),
            Step::Start(Found::NoInstaller) => words(
                self.say("There is nothing to install", "Es gibt nichts zu installieren"),
                self.say(
                    "This is a test build of the setup window, without WCleaner inside.",
                    "Dies ist ein Testbuild des Setup-Fensters ohne WCleaner.",
                )
                .into(),
                None,
            ),
            Step::Working => words(
                self.say("Installing WCleaner", "WCleaner wird installiert"),
                self.say(
                    "Windows asks for your permission first. After that it takes a few seconds.",
                    "Windows fragt zuerst nach Ihrer Erlaubnis. Danach dauert es ein paar Sekunden.",
                )
                .into(),
                None,
            ),
            Step::Standard => words(
                self.say("Go on in the other window", "Weiter im anderen Fenster"),
                self.say(
                    "The standard setup is open and says what it needs.",
                    "Das Standard-Setup ist geöffnet und sagt, was es braucht.",
                )
                .into(),
                None,
            ),
            Step::Done => words(
                self.say("WCleaner is ready", "WCleaner ist bereit"),
                self.say(
                    "You can also find it in the Start menu.",
                    "Sie finden es auch im Startmenü.",
                )
                .into(),
                Some(self.say("Launch WCleaner", "WCleaner starten")),
            ),
            Step::Stopped(Outcome::Refused) => words(
                self.say("Something is in the way", "Etwas steht im Weg"),
                self.say(
                    "There is another WCleaner installation or folder that setup doesn't touch. The standard setup says which.",
                    "Es gibt eine andere WCleaner-Installation oder einen Ordner, den das Setup nicht anrührt. Das Standard-Setup sagt, welchen.",
                )
                .into(),
                Some(self.say("Open standard setup", "Standard-Setup öffnen")),
            ),
            Step::Stopped(outcome) => {
                let detail = match outcome {
                    Outcome::Failed(detail) => detail.as_str(),
                    _ => "",
                };
                words(
                    self.say("WCleaner wasn't installed", "WCleaner wurde nicht installiert"),
                    format!(
                        "{} ({detail})",
                        self.say(
                            "Setup stopped before it was finished. The standard setup may say more.",
                            "Das Setup wurde vorzeitig beendet. Das Standard-Setup sagt vielleicht mehr.",
                        )
                    ),
                    Some(self.say("Open standard setup", "Standard-Setup öffnen")),
                )
            }
        }
    }
}

fn action(id: &str, label: &str, main: bool, c: Colors) -> View {
    let (rest, over, ink) = if main {
        (c.accent, c.accent_hover, c.on_accent)
    } else {
        (c.quiet, c.quiet_hover, c.primary)
    };
    button()
        .id(id.to_owned())
        .accessible_label(label.to_owned())
        .flex_row()
        .items_center()
        .justify_center()
        .min_h(42.)
        .px(20.)
        .rounded(10.)
        .border(if c.glass { 0. } else { 1. })
        .border_color(c.rim)
        .bg(rest)
        .hover(move |s| s.bg(over))
        .active(move |s| s.bg(over))
        .focus(move |s| s.outline(2., c.primary).outline_offset(2.))
        .child(
            text(label.to_owned())
                .text_size(15.)
                .font_weight(600)
                .text_color(ink),
        )
}

fn fact(label: &str, value: String, c: Colors) -> View {
    column()
        .grow()
        .flex_basis(0.)
        .min_w(0.)
        .gap(2.)
        .child(
            text(label.to_owned())
                .text_size(12.)
                .font_weight(500)
                .text_color(c.secondary),
        )
        .child(
            text(value)
                .text_size(14.)
                .font_weight(500)
                .text_color(c.primary)
                .text_wrap(true),
        )
}

fn facts(setup: &Setup, c: Colors) -> View {
    row()
        .w_full()
        .gap(16.)
        .px(24.)
        .py(16.)
        .items_start()
        .child(fact("Version", VERSION.into(), c))
        .child(fact(
            setup.say("For", "Für"),
            setup
                .say("Everyone on this PC", "Alle auf diesem PC")
                .into(),
            c,
        ))
        .child(fact(
            setup.say("Permission", "Erlaubnis"),
            setup
                .say("Windows asks once", "Windows fragt einmal")
                .into(),
            c,
        ))
}

fn panel(setup: &Setup, step: &Step, words: Words, c: Colors) -> View {
    let (heading, explanation, go) = words;
    let mut card = column()
        .relative()
        .w(560.)
        .max_w_percent(92.)
        .shrink_0()
        .rounded(16.)
        .overflow_hidden()
        .border(1.)
        .border_color(c.rim);
    // The glass is a layer of its own, see `frost` in the desktop's shell.
    let pane = div()
        .absolute()
        .top(0.)
        .left(0.)
        .w_full()
        .h_full()
        .rounded(16.)
        .bg(c.panel)
        .pointer_events(false)
        .accessible_hidden();
    card = card
        .child(if c.glass {
            pane.backdrop_blur(28.)
        } else {
            pane
        })
        .child(
            column()
                .w_full()
                .px(24.)
                .pt(24.)
                .pb(20.)
                .gap(8.)
                .child(
                    text(heading)
                        .heading(1)
                        .text_size(30.)
                        .font_weight(600)
                        .letter_spacing(-0.7)
                        .text_color(c.primary)
                        .text_wrap(true),
                )
                .child(
                    text(explanation)
                        .min_h(44.)
                        .text_size(15.)
                        .line_height(22.)
                        .text_color(c.secondary)
                        .text_wrap(true),
                ),
        )
        .child(div().w_full().h(1.).bg(c.line))
        .child(facts(setup, c))
        .child(div().w_full().h(1.).bg(c.line));
    let busy = matches!(step, Step::Working | Step::Standard);
    let mut buttons = row()
        .w_full()
        .px(24.)
        .py(14.)
        .min_h(70.)
        .gap(10.)
        .items_center()
        .justify_end();
    let note = setup.note.clone();
    let status = match step {
        Step::Working => Some(setup.say("Installing…", "Wird installiert…")),
        Step::Start(Found::Running) => Some(setup.say("Waiting…", "Warten…")),
        _ => None,
    };
    buttons = buttons.child(
        text_signal(move || {
            let note = note.get();
            if note.is_empty() {
                status.unwrap_or_default().into()
            } else {
                note
            }
        })
        .role(Role::Status)
        .grow()
        .flex_basis(0.)
        .min_w(0.)
        .text_wrap(true)
        .text_size(13.)
        .text_color(c.secondary),
    );
    if !busy {
        let window = setup.window.clone();
        let label = if go.is_some() && *step != Step::Done {
            setup.say("Cancel", "Abbrechen")
        } else {
            setup.say("Close", "Schließen")
        };
        buttons = buttons
            .child(action("setup-close", label, false, c).on_click(move || window.request_close()));
    }
    if let Some(label) = go {
        let setup = setup.clone();
        let step = step.clone();
        buttons = buttons.child(
            action("setup-go", label, true, c).on_click(move || match step {
                Step::Done => setup.launch(),
                Step::Stopped(_) => setup.install(true),
                _ => setup.install(false),
            }),
        );
    }
    card.child(buttons)
}

fn window(setup: Setup) -> View {
    let mark = SvgData::new(include_bytes!("../../desktop/src/precision/sweep.svg").to_vec())
        .expect("bundled Sweep mark");
    let mark = Arc::new(mark);
    component(move |cx| {
        let system = zgx::theme::Themes::of(&cx.runtime());
        let watch = setup.step.clone();
        let sky = sky::sunrise(cx, setup.step.clone());
        let setup = setup.clone();
        let body = switch_keeping_focus(
            move || (watch.get(), system.system_preferences().increased_contrast),
            move |(step, contrast), _| {
                let c = colors(contrast);
                let words = setup.words(&step);
                column()
                    .absolute()
                    .top(0.)
                    .left(0.)
                    .w_full()
                    .h_full()
                    .pt(CAPTION + 14.)
                    .px(24.)
                    .items_center()
                    .child(
                        svg("", mark.clone())
                            .size(60., 60.)
                            .shrink_0()
                            .accessible_hidden(),
                    )
                    .child(div().h(22.).shrink_0())
                    .child(panel(&setup, &step, words, c))
            },
        );
        div()
            .relative()
            .w_full()
            .h_full()
            .overflow_hidden()
            .bg(rgb(0x101115))
            .font_family(tok::FONT_SANS)
            .child(sky)
            .child(body)
            .child(
                div()
                    .absolute()
                    .top(0.)
                    .left(0.)
                    .w_full()
                    .h(CAPTION)
                    .window_drag(),
            )
    })
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    wcleaner_windows::load_libraries_from_windows_only();
    // For people who install on many PCs. Windows still asks for permission.
    if std::env::args()
        .skip(1)
        .any(|arg| ["/silent", "/verysilent", "--silent"].contains(&arg.to_lowercase().as_str()))
    {
        std::process::exit(match install::run(install::QUIET) {
            Outcome::Installed => 0,
            Outcome::Declined => 2,
            Outcome::Refused => 7,
            Outcome::Failed(_) => 1,
        });
    }
    // The same choice as in the desktop's `main`.
    if std::env::var_os("ZGX_RENDERER").is_none() {
        // SAFETY: no other thread is running yet.
        unsafe { std::env::set_var("ZGX_RENDERER", "gpu") };
    }
    let font: &[u8] = include_bytes!("../../desktop/src/precision/fonts/Geist.ttf");
    let opened = Rc::new(Cell::new(false));
    let shown = opened.clone();
    let run = Application::new()
        .font(zgx_desktop::FontData::new(Arc::<[u8]>::from(font))?)
        .window(WindowOptions {
            title: "WCleaner Setup".into(),
            titlebar: Titlebar::Inset,
            caption_height: Some(f64::from(CAPTION)),
            width: f64::from(WIDTH),
            height: f64::from(HEIGHT),
            resizable: false,
            ..Default::default()
        })
        .run(move |cx| {
            shown.set(true);
            let ready = cx.window_info.ready.clone();
            let icons = cx.ui.runtime.effect(move || {
                if ready.get() {
                    wcleaner_windows::apply_window_icons();
                }
            });
            cx.on_closed(move || drop(icons));
            let c = colors(false);
            cx.ui.theme().register(
                Theme::new("wcleaner-setup", ThemeKind::Dark)
                    .extending(zgx::theme::DARK)
                    .with(tok::ACCENT, c.accent)
                    .with(tok::TEXT_PRIMARY, c.primary)
                    .with(tok::FONT_SANS, zgx::text_layout::FontFamily::from("Geist")),
            );
            let _ = cx.ui.theme().set("wcleaner-setup");
            let step = cx.ui.signal(Step::Start(install::look()));
            // An installer that was started can't be called back.
            let running = step.clone();
            cx.on_close_requested(move || {
                !running.with_untracked(|step| matches!(step, Step::Working | Step::Standard))
            });
            let setup = Setup {
                step,
                note: cx.ui.signal(String::new()),
                tasks: cx.tasks.clone(),
                window: cx.window.clone(),
                german: wcleaner_windows::windows_speaks_german(),
            };
            setup.look();
            cx.render(window(setup));
        });
    // Without a window there is still the standard setup.
    if run.is_err() && !opened.get() {
        install::run("");
        return Ok(());
    }
    run
}
