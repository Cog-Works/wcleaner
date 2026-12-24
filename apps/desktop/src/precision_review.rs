//! Precision's modal review surface. Only the controller can change consent;
//! paths, risk, status and counts here come from its current scan snapshot.
use super::{Command, DesktopExec, SUMMARY_PAGE, Screen, TREE_PAGE, now, removal_ready, shortcut};
use crate::{
    precision::{action, bottom_edge, colors, control, heading, icon, mono, phrase, rule, space},
    scaled_font,
};
use std::time::{Duration, Instant};
use wcleaner_core::{AccountScope, CandidateReason, Confidence, EvidenceKind, ScanIntensity};
use wcleaner_scanner::review::{Item, Tree};
use zgx::{
    compose::{NodeHandle, RowAlign, ScrollIntoView, TaskRunner, prelude::*},
    container_query::Query,
    input::EventPhase,
    semantics::Role,
    text_layout::TextAlign,
};

const WIDTH: f32 = 952.;
const HEADER: f32 = 100.;
const TOOLBAR: f32 = 78.;
const FOOTER: f32 = 94.;
const INSET: f32 = space::PAGE + space::TIGHT;
const REGISTRY_ROW: f32 = 92.;
const FILE_ROW: f32 = 98.;

fn row_height(tree: Tree) -> f32 {
    match tree {
        Tree::Registry => REGISTRY_ROW,
        Tree::Files => FILE_ROW,
    }
}

/// A portal's scroll view only knows its final size after its first
/// layout pass. Focusing sooner can scroll past a fresh page's first rows.
fn when_measured(view: View, run: impl FnOnce(NodeHandle) + 'static) -> View {
    view.on_mount(move |node| {
        let mounted = node.clone();
        node.after_layout(move || {
            let target = mounted.clone();
            mounted.after_layout(move || {
                if target.is_mounted() {
                    run(target);
                }
            });
        });
    })
}

fn caption(value: impl Into<String>, size: f64, color: u32) -> View {
    text(value.into())
        .text_size(scaled_font(size))
        .text_color(rgb(color))
}

fn pill(value: &str, ink: u32, background: u32) -> View {
    row()
        .items_center()
        .px(space::RELATED)
        .min_h(scaled_font(26.))
        .rounded(7.)
        .bg(rgb(background))
        .shrink_0()
        .child(caption(value, 12., ink).font_weight(500))
}

fn byte_label(bytes: u64) -> String {
    let mut amount = bytes as f64;
    for unit in ["B", "KB", "MB", "GB", "TB", "PB", "EB"] {
        if amount < 1024. {
            return if unit == "B" {
                format!("{bytes} B")
            } else {
                format!("{amount:.1} {unit}")
            };
        }
        amount /= 1024.;
    }
    unreachable!("u64 byte counts fit in exabytes")
}

fn scope_name(scope: &AccountScope, language: &str) -> &'static str {
    match scope {
        AccountScope::Machine => phrase(language, "Machine", "Computer"),
        AccountScope::CurrentUser => phrase(language, "Current user", "Mein Profil"),
        AccountScope::AllUsers => phrase(language, "All profiles", "Alle Profile"),
    }
}

fn reason(reason: &CandidateReason) -> String {
    match reason {
        CandidateReason::Evidence {
            kind,
            confidence,
            detail,
        } => {
            let label = match kind {
                EvidenceKind::ProductId => "Product ID",
                EvidenceKind::InstallPath => "Install path",
                EvidenceKind::Publisher => "Publisher",
                EvidenceKind::DisplayName => "Display name",
                EvidenceKind::SharedOwnership => "Shared ownership",
                EvidenceKind::TracedChange => "Traced change",
            };
            format!("{label} · {confidence:?} confidence · {detail}")
        }
        CandidateReason::BelowThreshold { highest } => {
            format!("Below threshold · strongest evidence: {highest:?}")
        }
        CandidateReason::ProtectedRoot => "Protected system path".into(),
        CandidateReason::UserData => "Protected user data".into(),
        CandidateReason::RedirectedPath => "Redirected path".into(),
        CandidateReason::CustomExclusion => "Excluded by you".into(),
        CandidateReason::SharedDependency => "Shared dependency".into(),
        CandidateReason::SimilarNameOnly => "Similar name only".into(),
        CandidateReason::NoOwnershipEvidence => "Ownership not established".into(),
    }
}

fn registry_parent(item: &Item) -> Option<(&str, &str)> {
    item.parent
        .split_once(" · ")
        .filter(|(view, _)| matches!(*view, "X86" | "X64"))
}

/// A registry value shares its key path with its siblings. Always keep its
/// name and view in the visible identity, especially at final confirmation.
fn identity(item: &Item) -> String {
    if let Some((view, _)) = registry_parent(item) {
        format!("{view} · {}", path_label(item))
    } else {
        item.path.clone()
    }
}

fn path_label(item: &Item) -> String {
    if registry_parent(item).is_some_and(|(_, key)| key == item.path) {
        let name = if item.name.is_empty() {
            "(Default)"
        } else {
            &item.name
        };
        format!("{}  ›  {name}", item.path)
    } else {
        item.path.clone()
    }
}

fn disposition(item: &Item, language: &str) -> &'static str {
    use CandidateReason::*;
    if item.selectable() {
        // A relaxed scan can surface weaker evidence. Don't overstate it.
        if item.assessment.reasons.iter().any(|r| {
            matches!(
                r,
                Evidence {
                    confidence: Confidence::High,
                    ..
                }
            )
        }) {
            return phrase(language, "Owned", "Zugeordnet");
        }
        return phrase(language, "Eligible", "Auswählbar");
    }
    if item.follows_its_contents() {
        return phrase(language, "Goes when empty", "Entfällt, wenn leer");
    }
    for r in &item.assessment.reasons {
        match r {
            ProtectedRoot | UserData | RedirectedPath => {
                return phrase(language, "Protected", "Geschützt");
            }
            CustomExclusion => return phrase(language, "Excluded", "Ausgeschlossen"),
            SharedDependency => return phrase(language, "Shared", "Geteilt"),
            _ => {}
        }
    }
    phrase(language, "Review only", "Nur Ansicht")
}

/// Keep the reason an item cannot be selected in the scan line. The full
/// evidence trail remains available in the inspector and on confirmation.
fn subtitle(item: &Item) -> String {
    let reasons = &item.assessment.reasons;
    let context = match registry_parent(item) {
        Some((arch, _)) => format!("{} · {arch}", item.context),
        None => item.context.to_owned(),
    };
    let note = reasons
        .iter()
        .find(|r| !matches!(r, CandidateReason::Evidence { .. }))
        .map(reason)
        .or_else(|| {
            reasons.first().map(|r| match r {
                CandidateReason::Evidence { detail, .. } => detail.clone(),
                _ => reason(r),
            })
        });
    match note {
        Some(note) if !note.is_empty() => format!("{context} · {note}"),
        _ => context,
    }
}

fn evidence(item: &Item) -> String {
    item.assessment
        .reasons
        .iter()
        .map(reason)
        .collect::<Vec<_>>()
        .join("  ·  ")
}

fn clock_label(seconds: u64) -> String {
    format!("{:02}:{:02}", seconds / 60, seconds % 60)
}

fn countdown(expires: u64) -> View {
    let c = colors();
    component(move |cx| {
        let time = cx.state(now());
        // The task belongs to this mount. Navigating, cancelling, or changing
        // the plan drops it; a tick never tears down keyboard focus.
        if cx.try_service::<TaskRunner>().is_some() {
            let tick = time.clone();
            cx.tasks().spawn(async move {
                loop {
                    zgx::timer::sleep(Duration::from_secs(1)).await;
                    let current = now();
                    tick.set(current);
                    if current >= expires {
                        break;
                    }
                }
            });
        }
        row()
            .gap(space::TIGHT)
            .items_center()
            .px(space::RELATED)
            .py(space::TIGHT)
            .rounded(space::GROUP)
            .bg(rgb(c.safe_soft))
            .child(icon("clock", c.safe, 12.))
            .child(
                text_signal(move || clock_label(expires.saturating_sub(time.get())))
                    .font_weight(600)
                    .text_size(scaled_font(11.))
                    .text_color(rgb(c.safe)),
            )
    })
}

struct Panel<'a> {
    exec: &'a DesktopExec,
    language: &'a str,
    screen: &'a Screen,
    revision: u64,
    expires: Option<u64>,
    count: usize,
}

impl DesktopExec {
    pub(crate) fn review_view(&self, cx: &Context, language: &str) -> Option<View> {
        let state = self.review.screen.borrow();
        let screen = state.as_ref()?;
        Some(
            Panel {
                exec: self,
                language,
                screen,
                revision: self.review.revision.with_untracked(|r| *r),
                expires: screen.approval_expiry(now()),
                count: screen.selection_count(),
            }
            .view(cx),
        )
    }
}

impl Panel<'_> {
    fn tr<'s>(&self, en: &'s str, de: &'s str) -> &'s str {
        phrase(self.language, en, de)
    }

    fn intensity(&self) -> &'static str {
        match self.screen.review.options().intensity {
            ScanIntensity::Safe => self.tr("Safe", "Sicher"),
            ScanIntensity::Moderate => self.tr("Moderate", "Moderat"),
            ScanIntensity::Advanced => self.tr("Advanced", "Erweitert"),
        }
    }

    fn bind(&self, control: View, command: Command) -> View {
        let exec = self.exec.clone();
        let revision = self.revision;
        let c = colors();
        let control = control
            .focus(move |style| {
                style
                    .outline_width(1.)
                    .outline_color(rgb(c.accent))
                    .outline_offset(-1.)
            })
            .on_click(move || {
                // Retired rows may not act on a changed selection or a later scan.
                if exec.review.revision.with_untracked(|r| *r == revision) {
                    exec.dispatch(command);
                }
            });
        let control = match command {
            Command::Inspect(index) | Command::ToggleAt(index) => {
                let exec = self.exec.clone();
                control.on_event(move |cx| {
                    // Tab navigation does not change the inspection cursor.
                    // F7 must toggle the focused row, not a different item.
                    if cx.phase == EventPhase::Target
                        && shortcut(&cx.event) == Some(Command::Toggle)
                        && exec.review.revision.with_untracked(|r| *r == revision)
                    {
                        exec.dispatch(Command::ToggleAt(index));
                        cx.prevent_default();
                        cx.stop_propagation();
                    }
                })
            }
            _ => control,
        };
        if self.screen.focus != Some(command)
            || matches!(command, Command::Apply | Command::Approve | Command::Tree)
        {
            return control;
        }
        when_measured(control, |node| {
            node.focus();
        })
    }

    fn view(&self, cx: &Context) -> View {
        let c = colors();
        let s = self.screen;
        let title = format!(
            "{} — {}",
            self.tr("Leftover Review", "Rückstände prüfen"),
            s.entry.display_name
        );
        let revision = self.revision;
        let dismiss = self.exec.clone();
        let keyboard = self.exec.clone();
        let panel = modal(title, cx.state(true))
            .id("precision-review")
            .dismiss_on_backdrop(false)
            .autofocus(false)
            .on_dismiss(move || {
                if dismiss.review.revision.with_untracked(|r| *r == revision) {
                    dismiss.dispatch(Command::Cancel);
                }
            })
            .on_event(move |cx| {
                // Give a focused row first refusal on F7; other shortcuts
                // (especially Ctrl+Enter) must precede button activation.
                if let Some(command) = shortcut(&cx.event)
                    && match command {
                        Command::Toggle => cx.phase != EventPhase::Capture,
                        _ => cx.phase != EventPhase::Bubble,
                    }
                    && keyboard.review.revision.with_untracked(|r| *r == revision)
                {
                    keyboard.dispatch(command);
                    cx.prevent_default();
                    cx.stop_propagation();
                }
            })
            .w(WIDTH)
            .max_w_percent(94.)
            .h(self.height())
            .max_h_percent(90.)
            .p(0.)
            .gap(0.)
            .rounded(16.)
            .overflow_hidden()
            .bg(rgb(c.surface))
            .border(1.)
            .border_color(rgb(c.strong));
        let panel = crate::precision::clear_caption(cx, panel, WIDTH);
        let busy = s.scanning || s.executing;
        let tree_visible = !busy && !s.summary && s.notes_start.is_none();
        let mut body = column().w_full().min_w(0.).shrink_0().child(self.header());
        if tree_visible {
            body = body.child(self.toolbar());
        }
        let mut list =
            column()
                .w_full()
                .min_w(0.)
                .gap(if tree_visible { 0. } else { space::RELATED });
        if !tree_visible {
            list = list.py(space::PANEL);
        }
        if !s.status.is_empty() {
            list = list.child(
                caption(&s.status, 13., if busy { c.secondary } else { c.caution })
                    .role(Role::Status)
                    .text_wrap(true)
                    .w_full()
                    .pb(space::RELATED),
            );
        }
        if busy {
            list = list.child(
                caption(
                    self.tr("Esc requests cancellation.", "Mit Esc Abbruch anfordern."),
                    13.,
                    c.muted,
                )
                .text_wrap(true),
            );
        } else if let Some(start) = s.notes_start {
            list = self.notes(list, start);
        } else if s.summary {
            list = self.summary(list);
        } else {
            list = self.tree(list);
        }

        // Keep the footer pinned on normal displays. With enlarged text or
        // a short window, scroll the whole dialog as well so neither a
        // wrapped toolbar nor the approval buttons can collapse the results.
        let viewport = cx.state(None::<zgx::reactive::Signal<(f32, f32)>>);
        let observe = viewport.clone();
        let min_list = if busy {
            64.
        } else if tree_visible {
            row_height(s.tree)
        } else {
            160.
        };
        // At large system text sizes avoid forcing the result list into
        // a one-row nested scroll area. The existing pager still bounds it.
        let large_type = scaled_font(1.) >= 1.4;
        let outer_offset = if large_type {
            self.exec.review.offset.clone()
        } else {
            cx.state(0.)
        };
        body = if large_type {
            body.child(list)
        } else {
            body.child(
                scroll(self.exec.review.offset.clone())
                    .w_full()
                    .grow()
                    .flex_basis(0.)
                    .min_h(scaled_font(min_list as f64))
                    .focusable(false)
                    .scrollbar(true)
                    .scrollbar_style(crate::precision::rail())
                    .child(list),
            )
        };
        if !busy && s.notes_start.is_none() {
            body = body.child(self.footer());
        }
        let body = body.reactive_style(move || {
            let (w, h) = viewport
                .with(|v| v.as_ref().map(zgx::reactive::Signal::get))
                .unwrap_or_default();
            Styles::new()
                .min_h(h)
                .px(if w <= 720. { space::PANEL } else { INSET })
        });
        let content = scroll(outer_offset)
            .container()
            .w_full()
            .h_full()
            .scrollbar(true)
            .scrollbar_style(crate::precision::rail())
            .focusable(false)
            .on_mount(move |node| {
                observe.mutate(|v| {
                    *v = node.observe_size();
                    true
                });
            })
            .child(body);
        panel.child(crate::motion::review(
            content,
            crate::programs::motion_key(&s.entry.stable_id),
        ))
    }

    fn height(&self) -> f32 {
        let s = self.screen;
        if s.scanning || s.executing {
            return scaled_font(184.);
        }
        if s.summary || s.notes_start.is_some() {
            let (len, start, base) = if let Some(start) = s.notes_start {
                (s.notes_count(), start, HEADER + 2. * space::LARGE)
            } else {
                (
                    self.count,
                    s.summary_start,
                    HEADER + FOOTER + 4. * space::LARGE,
                )
            };
            let lines = len.saturating_sub(start).clamp(1, SUMMARY_PAGE) as f32;
            return (base + lines * (REGISTRY_ROW + space::RELATED)).min(620.)
                * scaled_font(1.).max(1.);
        }
        let len = s.review.items(s.tree).len();
        let rows = len
            .saturating_sub(s.cursor / TREE_PAGE * TREE_PAGE)
            .clamp(1, TREE_PAGE) as f32;
        let extra = usize::from(len > TREE_PAGE)
            + usize::from(s.notes_count() > 0)
            + usize::from(!s.status.is_empty());
        let size = HEADER
            + TOOLBAR
            + FOOTER
            + rows * row_height(s.tree)
            + (space::LARGE + space::RELATED) * extra as f32
            + if s.expanded.is_some() {
                3. * space::LARGE
            } else {
                0.
            };
        // Two frame edges, one list divider, and a point of headroom for
        // fractional glyph metrics (no one-pixel phantom scrollbar).
        4. + size * scaled_font(1.).max(1.)
    }

    fn header(&self) -> View {
        let c = colors();
        let s = self.screen;
        let (badge, subtitle, close) = if s.executing {
            (
                self.tr("IN PROGRESS", "WIRD ENTFERNT"),
                self.tr(
                    "Each approved target is revalidated and backed up before removal.",
                    "Jedes freigegebene Ziel wird vor dem Entfernen erneut geprüft und gesichert.",
                ),
                self.tr("Request cancellation", "Abbruch anfordern"),
            )
        } else if s.scanning {
            (
                self.tr("SCANNING", "SUCHE LÄUFT"),
                self.tr("Inspecting file and registry ownership. No changes are made.", "Dateien und Registrierung werden auf Zugehörigkeit geprüft. Es wird nichts geändert."),
                self.tr("Cancel scan", "Suche abbrechen"),
            )
        } else if s.notes_start.is_some() {
            (
                self.tr("SCAN NOTES", "HINWEISE"),
                self.tr("Review skipped locations and excluded paths. Changing exclusions restarts the scan.", "Übersprungene Orte und ausgeschlossene Pfade. Geänderte Ausschlüsse starten die Suche neu."),
                self.tr("Back to results", "Zurück zu den Ergebnissen"),
            )
        } else if self.expires.is_some() {
            (
                self.tr("APPROVED", "FREIGEGEBEN"),
                self.tr("Backups cannot undo a vendor uninstall. Only the approved selection can be removed.", "Nur freigegebene Ziele werden entfernt. Sicherungen machen eine Deinstallation nicht rückgängig."),
                self.tr("Back to results", "Zurück zu den Ergebnissen"),
            )
        } else if s.summary {
            (
                self.tr("CONFIRM PLAN", "PLAN PRÜFEN"),
                self.tr("Check each selected target. Approval expires in 15 minutes and does not remove anything.", "Bitte alle Ziele prüfen. Die Freigabe gilt 15 Minuten und löscht noch nichts."),
                self.tr("Back to results", "Zurück zu den Ergebnissen"),
            )
        } else {
            (
                self.tr("Read-only preview", "Nur Vorschau"),
                self.tr("Only owned items can be backed up and removed. Shared items stay on your machine.", "Ziele zum Sichern und Entfernen auswählen. Geteilte oder unklare Einträge bleiben geschützt."),
                if s.expanded.is_some() {
                    self.tr("Collapse details", "Details schließen")
                } else {
                    self.tr("Discard review", "Prüfung verwerfen")
                },
            )
        };
        let read_only = !s.executing && !s.scanning && !s.summary && s.notes_start.is_none();
        let (ink, bg) = if read_only || self.expires.is_some() {
            (c.safe, c.safe_soft)
        } else {
            (c.caution, c.caution_soft)
        };
        let status = row()
            .gap(space::TIGHT)
            .items_center()
            .px(space::RELATED)
            .min_h(scaled_font(26.))
            .rounded(7.)
            .bg(rgb(bg))
            .child(icon(
                if read_only {
                    "shield-check"
                } else {
                    "shield-alert"
                },
                ink,
                14.,
            ))
            .child(caption(badge, 12., ink).font_weight(500));
        let exit = button()
            .id("review-close")
            .size(space::LARGE, space::LARGE)
            .p(0.)
            .shrink_0()
            .items_center()
            .justify_center()
            .rounded(6.)
            .bg(rgb(c.surface))
            .border(0.)
            .hover(move |v| v.bg(rgb(c.hover)))
            .accessible_label(format!("{close} (Esc)"))
            .child(icon("x", c.secondary, 19.));
        let name = format!("/  {}", s.entry.display_name);
        let title = row()
            .min_w(0.)
            .grow()
            .flex_basis(0.)
            .items_center()
            .gap(space::GROUP)
            .when_container(Query::new().max_w(scaled_font(710.)), |s| {
                s.flex_col().items_start().gap(space::TIGHT)
            })
            .child(
                heading(self.tr("Leftover review", "Rückstände prüfen"), 24.)
                    .heading(2)
                    .text_wrap(true)
                    .min_w(0.),
            )
            .child(
                caption(&name, 18., c.secondary)
                    .grow()
                    .flex_basis(0.)
                    .min_w(0.)
                    .truncate()
                    .when_container(Query::new().max_w(scaled_font(710.)), |s| {
                        s.w_full().flex_basis(zgx::layout::Length::Auto)
                    })
                    .tooltip(name),
            );
        column()
            .w_full()
            .min_h(HEADER)
            .shrink_0()
            .pt(INSET)
            .gap(space::PANEL)
            .child(
                row()
                    .w_full()
                    .min_h(38.)
                    .items_center()
                    .gap(space::RELATED)
                    .child(title)
                    .child(
                        status
                            .when_container(Query::new().max_w(scaled_font(520.)), |s| s.hidden()),
                    )
                    .child(
                        self.bind(exit, Command::Cancel)
                            .tooltip(format!("{close} (Esc)")),
                    ),
            )
            .child(
                caption(subtitle, 14., c.secondary)
                    .line_height(scaled_font(17.))
                    .text_wrap(true)
                    .w_full(),
            )
    }

    fn segment(&self, label: &str, active: bool, command: Command) -> View {
        let c = colors();
        let tab = command == Command::Tree;
        let ink = if active { c.primary } else { c.secondary };
        let mut button = button()
            .min_h(scaled_font(30.).max(30.))
            .px(space::GROUP)
            .py(0.)
            .rounded(6.)
            .border(0.)
            .bg(rgb(if active { c.selected } else { c.sidebar }))
            .accessible_label(label)
            .child(caption(label, 13., ink).font_weight(500));
        if tab {
            button = button.role(Role::Tab).selected_when(move || active);
        } else {
            button = button.pressed_when(move || active);
        }
        if active && tab && self.screen.focus == Some(Command::Tree) {
            // A switched tab keeps focus; never move it onto the other tree.
            when_measured(button.focusable(true), |node| {
                node.focus_with(false);
            })
        } else if active {
            button.focusable(false)
        } else {
            self.bind(button.hover(move |style| style.bg(rgb(c.hover))), command)
        }
    }

    fn toolbar(&self) -> View {
        let c = colors();
        let s = self.screen;
        let opts = s.review.options();
        let registry = s.tree == Tree::Registry;
        let all = opts.scope == AccountScope::AllUsers;
        let local = if s.entry.account_scope == AccountScope::Machine {
            self.tr("Install folder", "Installationsort")
        } else {
            self.tr("This user", "Mein Profil")
        };
        let count = |name: &str, tree| format!("{name}  {}", s.review.items(tree).len());
        let group = || {
            row()
                .p(space::TIGHT)
                .gap(space::TIGHT)
                .items_center()
                .flex_wrap()
                .rounded(9.)
                .border(1.)
                .border_color(rgb(c.border))
                .bg(rgb(c.sidebar))
        };
        row()
            .w_full()
            .min_h(TOOLBAR)
            .shrink_0()
            .py(space::PANEL)
            .items_center()
            .justify_between()
            .flex_wrap()
            .gap(space::GROUP)
            .child(
                group()
                    .role(Role::TabList)
                    .accessible_label(self.tr("Leftover tree", "Rückstände"))
                    .child(
                        self.segment(&count(self.tr("Registry keys", "Registrierung"), Tree::Registry), registry, Command::Tree)
                            .shortcut("F3")
                            .id("review-registry"),
                    )
                    .child(
                        self.segment(&count(self.tr("Files", "Dateien"), Tree::Files), !registry, Command::Tree)
                            .shortcut("F3")
                            .id("review-files"),
                    )
                    .tooltip(self.tr("Switch between registry and files (F3).", "Zwischen Registrierung und Dateien wechseln (F3).")),
            )
            .child(
                row()
                    .gap(space::GROUP)
                    .flex_wrap()
                    .child(
                        group()
                            .child(self.segment(local, !all, Command::Scope))
                            .child(self.segment(self.tr("All profiles", "Alle Profile"), all, Command::Scope))
                            .tooltip(
                                self.tr("File scan scope (F4). A change clears selections and rescans.", "Suchbereich für Dateien (F4). Bei Änderung beginnt die Suche ohne Auswahl neu."),
                            ),
                    )
                    .child(
                        group()
                            .child(self.segment(
                                self.tr("Safe", "Sicher"),
                                opts.intensity == ScanIntensity::Safe,
                                Command::Safe,
                            ))
                            .child(self.segment(
                                self.tr("Moderate", "Moderat"),
                                opts.intensity == ScanIntensity::Moderate,
                                Command::Moderate,
                            ))
                            .child(self.segment(
                                self.tr("Advanced", "Erweitert"),
                                opts.intensity == ScanIntensity::Advanced,
                                Command::Advanced,
                            ))
                            .tooltip(
                                self.tr("Scan intensity (F6). A change clears selections and rescans.", "Suchtiefe (F6). Bei Änderung beginnt die Suche ohne Auswahl neu."),
                            ),
                    ),
            )
    }

    fn all_items(&self) -> impl Iterator<Item = &Item> {
        let review = &self.screen.review;
        review
            .items(Tree::Registry)
            .iter()
            .chain(review.items(Tree::Files))
    }

    fn nothing_to_select(&self) -> bool {
        self.all_items().next().is_some() && !self.all_items().any(Item::selectable)
    }

    fn tree(&self, mut list: View) -> View {
        let s = self.screen;
        let c = colors();
        let items = s.review.items(s.tree);
        if s.notes_count() > 0 {
            let n = s.review.notices().len() + s.notices.len();
            let label = format!(
                "{}: {n}  ·  {}: {}",
                self.tr("Scan notes", "Suchhinweise"),
                self.tr("Exclusions", "Ausschlüsse"),
                s.review.options().exclusions.len()
            );
            list = list.child(self.bind(
                action(label).id("review-notes").mb(space::RELATED),
                Command::Notes,
            ));
        }
        if items.is_empty() {
            if s.status.is_empty() {
                let (other, tab) = match s.tree {
                    Tree::Registry => (Tree::Files, self.tr("Files", "Dateien")),
                    Tree::Files => (Tree::Registry, self.tr("Registry keys", "Registrierung")),
                };
                let others = s.review.items(other).len();
                let elsewhere = match others {
                    0 => String::new(),
                    n => format!(" · {n} {} {tab}", self.tr("found under", "gefunden unter")),
                };
                list = list.child(caption(
                    format!(
                        "{} · {}{elsewhere}",
                        self.tr("Nothing found here", "Hier nichts gefunden"),
                        self.intensity()
                    ),
                    14.,
                    c.secondary,
                ));
            }
            return list
                .child(self.bind(action(self.tr("Rescan", "Erneut suchen")), Command::Rescan));
        }
        if self.nothing_to_select() {
            list = list.child(
                caption(
                    self.tr(
                        "Nothing can be selected. Each row says why it is locked, and the scan notes have the details.",
                        "Nichts ist auswählbar. Der Grund steht in jeder Zeile, Einzelheiten stehen in den Suchhinweisen.",
                    ),
                    14.,
                    c.secondary,
                )
                .w_full()
                .text_wrap(true)
                .mb(space::RELATED),
            );
        }
        let start = s.cursor / TREE_PAGE * TREE_PAGE;
        if items.len() > TREE_PAGE {
            list = list.child(
                self.pager(start, items.len(), TREE_PAGE, true)
                    .mb(space::RELATED),
            );
        }
        list = list.child(rule());
        for (index, item) in items.iter().enumerate().skip(start).take(TREE_PAGE) {
            list = list.child(self.item(index, item));
        }
        list
    }

    fn item(&self, index: usize, item: &Item) -> View {
        let c = colors();
        let selected = item.selected();
        let eligible = item.selectable();
        let expanded = self.screen.expanded == Some(index);
        let title = identity(item);
        let square = if eligible {
            let mut mark = row()
                .size(19., 19.)
                .rounded(5.)
                .items_center()
                .justify_center()
                .border(1.)
                .border_color(rgb(if selected { c.accent } else { c.muted }))
                .bg(rgb(if selected { c.accent } else { c.surface }));
            if selected {
                mark = mark.child(icon("check", c.on_accent(), 14.));
            }
            mark
        } else if item.follows_its_contents() {
            icon("folder", c.muted, 16.)
        } else {
            icon("lock-keyhole", c.caution, 16.)
        };
        let check = button()
            .w(space::PAGE)
            .h(space::PAGE)
            .p(0.)
            .rounded(space::TIGHT)
            .items_center()
            .justify_center()
            .bg(rgba(0))
            .border(0.)
            .role(Role::CheckBox)
            .checked_when(move || selected)
            .accessible_label(format!("{} {title}", self.tr("Select", "Auswählen:")))
            .disabled(!eligible)
            .disabled_style(|s| s.opacity(1.))
            .id(format!("review-check-{index}"))
            .child(square);
        let check = if eligible {
            self.bind(check, Command::ToggleAt(index))
        } else {
            check
        };
        let subtitle = subtitle(item);
        let detail = button()
            .id(format!("review-inspect-{index}"))
            .p(0.)
            .flex_basis(0.)
            .grow()
            .min_w(0.)
            .items_start()
            .bg(rgba(0))
            .border(0.)
            .accessible_label(format!(
                "{} {title} · {subtitle}",
                self.tr("Inspect", "Prüfen:")
            ))
            .child(
                column()
                    .w_full()
                    .gap(space::RELATED)
                    .child(mono(path_label(item), 13., c.primary).truncate().w_full())
                    .child(caption(subtitle, 13., c.muted).truncate().w_full()),
            );
        let (ink, bg) = if eligible {
            (c.safe, c.safe_soft)
        } else if item.follows_its_contents() {
            (c.secondary, c.elevated)
        } else {
            (c.caution, c.caution_soft)
        };
        let size = if self.screen.tree == Tree::Registry && item.logical_bytes == 0 {
            "—".into()
        } else {
            byte_label(item.logical_bytes)
        };
        let amounts = row()
            .items_center()
            .gap(space::PANEL)
            .child(pill(disposition(item, self.language), ink, bg))
            .child(
                mono(size, 13., c.secondary)
                    .w(scaled_font(90.))
                    .text_align(TextAlign::Right)
                    .shrink_0(),
            );
        let small = || Query::new().max_w(scaled_font(568.));
        let card = row()
            .w_full()
            .items_center()
            .gap(space::GROUP)
            .child(check.shrink_0())
            .child(
                row()
                    .grow()
                    .min_w(0.)
                    .flex_basis(0.)
                    .gap(space::PANEL)
                    .items_center()
                    .when_container(small(), |s| s.flex_col().items_start().gap(space::RELATED))
                    .child(
                        self.bind(detail, Command::Inspect(index))
                            .when_container(small(), |s| {
                                s.w_full().flex_basis(zgx::layout::Length::Auto)
                            }),
                    )
                    .child(amounts),
            );
        let mut block = column()
            .w_full()
            .shrink_0()
            .min_h(row_height(self.screen.tree))
            .gap(space::RELATED)
            .justify_center()
            .px(space::RELATED)
            .py(space::GROUP)
            .border_edges(bottom_edge())
            .border_color(rgb(c.border))
            .bg(rgb(if expanded { c.elevated } else { c.surface }))
            .hover(move |style| style.bg(rgb(c.elevated)))
            .child(card);
        if expanded {
            let label = if self.screen.tree == Tree::Registry {
                self.tr(
                    "Exclude key and rescan",
                    "Schlüssel ausschließen und neu suchen",
                )
            } else {
                self.tr(
                    "Exclude path and rescan",
                    "Pfad ausschließen und neu suchen",
                )
            };
            block = block.child(
                column()
                    .pl(space::GUTTER)
                    .gap(space::RELATED)
                    .w_full()
                    .items_start()
                    .child(mono(title, 12., c.primary).text_wrap(true).w_full())
                    .child(
                        caption(
                            format!(
                                "{} · {} · {}",
                                item.context,
                                disposition(item, self.language),
                                evidence(item)
                            ),
                            12.,
                            c.secondary,
                        )
                        .text_wrap(true)
                        .w_full(),
                    )
                    .child(self.bind(action(label), Command::Exclude).tooltip(self.tr(
                        "Rescanning clears all selections.",
                        "Eine erneute Suche hebt die Auswahl auf.",
                    ))),
            );
            // Bring the attached evidence into view, not just the row
            // header, when the user inspects a result near the lower edge.
            block = when_measured(block, |target| {
                target.scroll_into_view(ScrollIntoView {
                    block: RowAlign::Nearest,
                    inline: RowAlign::Nearest,
                    animate: Some(false),
                });
            });
        }
        block
    }

    fn pager(&self, start: usize, len: usize, page: usize, tree: bool) -> View {
        let c = colors();
        let (back, next) = if tree {
            (Command::PageBack, Command::PageForward)
        } else {
            (Command::Previous, Command::Next)
        };
        row()
            .w_full()
            .gap(space::RELATED)
            .items_center()
            .flex_wrap()
            .child(
                self.bind(
                    action(self.tr("Previous", "Zurück"))
                        .id("review-previous")
                        .disabled(start == 0),
                    back,
                ),
            )
            .child(mono(
                format!(
                    "{}–{} {} {len}",
                    start + 1,
                    (start + page).min(len),
                    self.tr("of", "von")
                ),
                12.,
                c.secondary,
            ))
            .child(
                self.bind(
                    action(self.tr("Next", "Weiter"))
                        .id("review-next")
                        .disabled(start + page >= len),
                    next,
                ),
            )
            .child(caption(
                if tree {
                    self.tr(
                        "Ctrl+↑/↓ to inspect · F7 to toggle",
                        "Strg+↑/↓ zum Prüfen · F7 zum Auswählen",
                    )
                } else {
                    self.tr("Ctrl+↑/↓ to change page", "Strg+↑/↓ für Seitenwechsel")
                },
                11.,
                c.muted,
            ))
    }

    fn notes(&self, mut list: View, start: usize) -> View {
        let s = self.screen;
        let c = colors();
        let opts = s.review.options();
        if !opts.exclusions.is_empty() {
            list = list.child(
                self.bind(
                    action(self.tr(
                        "Clear exclusions and rescan",
                        "Ausschlüsse löschen und neu suchen",
                    )),
                    Command::ClearExclusions,
                )
                .tooltip(self.tr(
                    "Rescanning clears all selections.",
                    "Eine erneute Suche hebt die Auswahl auf.",
                )),
            );
        }
        if s.notes_count() > SUMMARY_PAGE {
            list = list.child(self.pager(start, s.notes_count(), SUMMARY_PAGE, false));
        }
        for (label, value) in opts
            .exclusions
            .iter()
            .map(|p| (self.tr("Excluded", "Ausgeschlossen"), p))
            .chain(
                s.review
                    .notices()
                    .iter()
                    .chain(&s.notices)
                    .map(|p| (self.tr("Scan notice", "Suchhinweis"), p)),
            )
            .skip(start)
            .take(SUMMARY_PAGE)
        {
            list = list.child(
                column()
                    .w_full()
                    .gap(space::TIGHT)
                    .p(space::GROUP)
                    .bg(rgb(c.panel))
                    .rounded(space::RELATED)
                    .child(caption(label, 11., c.caution))
                    .child(mono(value, 12., c.primary).w_full().text_wrap(true)),
            );
        }
        list
    }

    fn summary(&self, mut list: View) -> View {
        let c = colors();
        let s = self.screen;
        let options = s.review.options();
        let registry = s.review.items(Tree::Registry);
        let files = s.review.items(Tree::Files);
        let keys = registry.iter().filter(|item| item.selected()).count();
        let targets = format!(
            "{}  ·  {}: {keys}  ·  {}: {}",
            s.entry.display_name,
            self.tr("Registry", "Registrierung"),
            self.tr("Files", "Dateien"),
            self.count - keys
        );
        let scope = format!(
            "{} · {}: {} · {}: {} · {}: {}",
            s.entry.stable_id,
            self.tr("Registry", "Registrierung"),
            scope_name(&s.entry.account_scope, self.language),
            self.tr("File scope", "Dateisuche"),
            scope_name(&options.scope, self.language),
            self.tr("Scan", "Suchtiefe"),
            self.intensity()
        );
        let backup = self.tr("Each target requires a verified backup before removal. Restoring leftovers cannot undo a vendor uninstall.", "Vor dem Entfernen ist eine geprüfte Sicherung erforderlich. Die Wiederherstellung macht keine Deinstallation rückgängig.");
        list = list
            .child(
                caption(targets, 14., c.primary)
                    .font_weight(600)
                    .text_wrap(true)
                    .w_full(),
            )
            .child(mono(scope, 12., c.secondary).text_wrap(true).w_full())
            .child(caption(backup, 12., c.caution).w_full().text_wrap(true));
        if self.expires.is_none() && s.approved_at.is_some() {
            list = list.child(caption(
                self.tr("Approval expired. Review the targets before approving again.", "Die Freigabe ist abgelaufen. Vor der nächsten Freigabe die Ziele erneut prüfen."),
                12.,
                c.caution,
            ));
        }
        if self.count > SUMMARY_PAGE {
            list = list.child(self.pager(s.summary_start, self.count, SUMMARY_PAGE, false));
        }
        for item in registry
            .iter()
            .chain(files)
            .filter(|i| i.selected())
            .skip(s.summary_start)
            .take(SUMMARY_PAGE)
        {
            list = list.child(
                column()
                    .w_full()
                    .p(space::GROUP)
                    .gap(space::TIGHT)
                    .border(1.)
                    .border_color(rgb(c.border))
                    .bg(rgb(c.panel))
                    .rounded(space::RELATED)
                    .child(
                        mono(identity(item), 12., c.primary)
                            .w_full()
                            .text_wrap(true),
                    )
                    .child(
                        caption(
                            format!("{} · {}", item.context, evidence(item)),
                            11.,
                            c.secondary,
                        )
                        .w_full()
                        .text_wrap(true),
                    ),
            );
        }
        list
    }

    fn footer(&self) -> View {
        let c = colors();
        let s = self.screen;
        // Registry sizes are not measured; logical file size is not a promise
        // about freed disk space (hard links and backups change that total).
        let (files, bytes) = s
            .review
            .items(Tree::Files)
            .iter()
            .filter(|i| i.selected())
            .fold((0usize, 0_u64), |(count, n), i| {
                (count + 1, n.saturating_add(i.logical_bytes))
            });
        let measured = if self.count == 0 {
            byte_label(0)
        } else if files == 0 {
            self.tr("Registry only", "Nur Registrierung").to_owned()
        } else {
            format!(
                "{} {}",
                byte_label(bytes),
                self.tr("in files", "in Dateien")
            )
        };
        let mut counts = row().gap(space::GROUP).items_center().flex_wrap().child(
            caption(
                format!(
                    "{} {}   ·   {}",
                    self.count,
                    self.tr("selected", "ausgewählt"),
                    measured
                ),
                14.,
                c.secondary,
            )
            .tooltip(self.tr(
                "Logical size of selected files only. Registry sizes are not measured.",
                "Logische Dateigröße ohne Registrierungseinträge.",
            )),
        );
        if let Some(expires) = self.expires {
            counts = counts.child(countdown(expires));
        }
        let mut buttons = row().gap(space::GROUP).items_center().flex_wrap();
        if s.summary {
            buttons = buttons.child(self.bind(
                action(self.tr("Back (F10)", "Zurück (F10)")).id("review-back"),
                Command::Summary,
            ));
        } else {
            if self.all_items().any(Item::selected) {
                buttons = buttons.child(self.bind(
                    action(self.tr("Clear (F9)", "Abwählen (F9)")),
                    Command::Clear,
                ));
            }
            buttons = buttons.child(
                self.bind(
                    control(self.tr("Select all (F8)", "Alle auswählen (F8)"), false)
                        .id("review-select-all")
                        .child(icon("list-checks", c.primary, 17.))
                        .child(
                            caption(
                                self.tr("Select all   F8", "Alle auswählen   F8"),
                                14.,
                                c.primary,
                            )
                            .font_weight(600),
                        )
                        .disabled(!self.all_items().any(|i| i.selectable() && !i.selected())),
                    Command::SelectAll,
                )
                .tooltip(self.tr(
                    "Select every registry key and file that can be removed (F8).",
                    "Alle Registrierungsschlüssel und Dateien auswählen, die entfernt werden können (F8).",
                )),
            );
        }
        if self.expires.is_some() {
            let label = self.tr(
                "Back Up & Remove Approved",
                "Freigegebene sichern und entfernen",
            );
            let remove = crate::precision::danger_control(label)
                .id("review-remove")
                .disabled(
                    !removal_ready(s.approved_at, Instant::now())
                        || self.exec.running.with_untracked(|v| *v),
                )
                .child(icon("shield-alert", c.on_accent(), 16.))
                .child(
                    caption(label, 14., c.on_accent())
                        .font_weight(600)
                        .text_wrap(true),
                );
            buttons = buttons.child(self.bind(remove, Command::Apply));
        } else {
            let (command, id, label, hint) = if s.summary {
                (
                    Command::Approve,
                    "review-approve",
                    self.tr(
                        "Approve selection   ·   15 min",
                        "Auswahl freigeben (15 Min.)",
                    ),
                    self.tr(
                        "Approve for 15 minutes (Ctrl+Enter). This does not remove anything.",
                        "Für 15 Minuten freigeben (Strg+Eingabe). Dies entfernt noch nichts.",
                    ),
                )
            } else {
                (
                    Command::Summary,
                    "review-plan",
                    self.tr("Approve plan   ·   15 min", "Plan freigeben (15 Min.)"),
                    self.tr("Review the selection first (F10). Approval and removal are separate steps.", "Zuerst die Auswahl prüfen (F10). Freigabe und Entfernen sind getrennte Schritte."),
                )
            };
            let control = control(label, true)
                .id(id)
                .disabled(self.count == 0)
                .child(icon("circle-check", c.on_accent(), 17.))
                .child(
                    caption(label, 14., c.on_accent())
                        .font_weight(600)
                        .text_wrap(true),
                );
            buttons = buttons.child(self.bind(control, command).tooltip(hint));
        }
        row()
            .w_full()
            .min_h(FOOTER)
            .shrink_0()
            .pt(space::PANEL)
            .pb(INSET)
            .gap(space::GROUP)
            .items_center()
            .justify_between()
            .flex_wrap()
            .child(counts)
            .child(buttons)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use wcleaner_core::{OwnershipEvidence, RegistryView};
    use wcleaner_scanner::{
        RegistryProvider, RegistryScanRoot,
        review::{Review, ReviewOptions},
    };

    struct Provider;
    impl RegistryProvider for Provider {
        fn subkeys(&self, _: &RegistryView, _: &str) -> Result<Vec<String>, String> {
            Ok(vec![])
        }
        fn values(&self, _: &RegistryView, _: &str) -> Result<Vec<(String, String)>, String> {
            Ok(vec![
                ("Alpha".into(), "FixtureApp".into()),
                ("Beta".into(), "FixtureApp".into()),
            ])
        }
    }

    fn fixture() -> Review {
        fixture_with(EvidenceKind::ProductId, vec![])
    }

    fn fixture_with(kind: EvidenceKind, exclusions: Vec<String>) -> Review {
        let mut review = Review::new(ReviewOptions {
            scope: AccountScope::Machine,
            intensity: ScanIntensity::Safe,
            exclusions,
        });
        let roots = [RegistryView::X64, RegistryView::X86]
            .into_iter()
            .map(|view| RegistryScanRoot {
                key_path: r"HKLM\Shared".into(),
                shared_key: true,
                view,
                match_terms: vec!["FixtureApp".into()],
                evidence: vec![OwnershipEvidence {
                    kind: kind.clone(),
                    confidence: Confidence::High,
                    detail: "Synthetic registration".into(),
                }],
            })
            .collect();
        review.scan(vec![], roots, &Provider, Arc::default());
        review
    }

    #[test]
    fn review_names_a_value_and_its_registry_view_and_disables_failed_identity() {
        let mut review = fixture();
        let items = review.items(Tree::Registry);
        assert_eq!(items.len(), 4);
        let names: std::collections::HashSet<_> = items.iter().map(identity).collect();
        assert_eq!(names.len(), 4);
        assert!(
            names
                .iter()
                .any(|s| s.contains("X64") && s.ends_with("Alpha"))
        );
        assert!(
            names
                .iter()
                .any(|s| s.contains("X86") && s.ends_with("Beta"))
        );
        assert!(
            items
                .iter()
                .all(|item| path_label(item).ends_with(&item.name))
        );
        review.capture_identities("fixture-owner", |_| Err("Identity unavailable".into()));
        review.select(Tree::Registry, None, true);
        assert!(
            review
                .items(Tree::Registry)
                .iter()
                .all(|i| !i.selected() && disposition(i, "en") != "Owned")
        );
    }

    #[test]
    fn shared_values_without_product_identity_are_not_selectable_even_with_high_confidence() {
        let mut review = fixture_with(EvidenceKind::Publisher, vec![]);
        assert_eq!(review.items(Tree::Registry).len(), 4);
        review.select(Tree::Registry, None, true);
        for item in review.items(Tree::Registry) {
            assert_eq!(disposition(item, "en"), "Shared");
            assert_eq!(disposition(item, "de-DE"), "Geteilt");
            assert!(!item.selectable() && !item.selected());
            assert!(subtitle(item).contains("Shared dependency"));
        }
        review.approve("op".into(), "user".into(), 100);
        assert!(review.approved(100).is_none());
    }

    #[test]
    fn exclusions_survive_rescan_and_scope_reset_invalidates_approval() {
        let excluded = fixture_with(EvidenceKind::ProductId, vec![r"hklm\SHARED".into()]);
        assert!(excluded.items(Tree::Registry).is_empty());
        let mut review = fixture();
        review.select(Tree::Registry, None, true);
        review.approve("op".into(), "user".into(), 100);
        assert!(review.approved(100).is_some());
        let mut options = review.options().clone();
        options.scope = AccountScope::AllUsers;
        review.reset(options);
        assert!(review.approved(101).is_none());
        assert!(review.items(Tree::Registry).is_empty());
    }

    #[test]
    fn approval_countdown_uses_engine_deadline_and_removal_is_distinct() {
        let mut review = fixture();
        review.select(Tree::Registry, Some(0), true);
        review.approve("op".into(), "user".into(), 100);
        let (_, approval) = review.approved(100).unwrap();
        assert_eq!(clock_label(approval.expires_epoch_seconds - 100), "15:00");
        assert_eq!(clock_label(approval.expires_epoch_seconds - 999), "00:01");
        assert!(review.approved(1000).is_none());
        let granted = Instant::now();
        assert!(!removal_ready(None, granted));
        assert!(!removal_ready(
            Some(granted),
            granted + Duration::from_millis(500)
        ));
        assert!(removal_ready(
            Some(granted),
            granted + Duration::from_secs(1)
        ));
        review.select(Tree::Registry, Some(1), true);
        assert!(review.approved(101).is_none());
    }

    #[test]
    fn an_uninstalled_programs_files_can_all_be_selected_and_a_lock_stops_that() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("fixture-updater");
        std::fs::create_dir_all(root.join("pending")).unwrap();
        for file in ["a.bin", "pending/b.bin"] {
            std::fs::write(root.join(file), b"synthetic").unwrap();
        }
        let mut review = Review::new(ReviewOptions {
            scope: AccountScope::CurrentUser,
            intensity: ScanIntensity::Moderate,
            exclusions: vec![],
        });
        review.scan(
            vec![wcleaner_scanner::FileScanRoot {
                path: root.clone(),
                evidence: vec![OwnershipEvidence {
                    kind: EvidenceKind::DisplayName,
                    confidence: Confidence::Medium,
                    detail: "Synthetic name".into(),
                }],
                similar_name_only: false,
                shared_dependency: false,
            }],
            vec![],
            &Provider,
            Arc::default(),
        );
        review.set_uninstalled_roots(vec![root.to_string_lossy().into_owned()]);
        let items = review.items(Tree::Files);
        let (files, folders): (Vec<_>, Vec<_>) = items.iter().partition(|i| i.selectable());
        assert_eq!((files.len(), folders.len()), (2, 2));
        for folder in folders {
            assert!(folder.follows_its_contents());
            assert_eq!(disposition(folder, "en"), "Goes when empty");
        }
        review.select(Tree::Files, None, true);
        assert_eq!(
            review
                .items(Tree::Files)
                .iter()
                .filter(|i| i.selected())
                .count(),
            2
        );

        review.lock("Owner unknown · locked");
        review.select(Tree::Files, None, true);
        for item in review.items(Tree::Files) {
            assert!(!item.selectable() && !item.selected());
            assert!(subtitle(item).starts_with("Owner unknown · locked"));
            assert_eq!(disposition(item, "en"), "Review only");
        }
    }

    #[test]
    fn sizes_do_not_claim_reclaimable_space() {
        assert_eq!(byte_label(0), "0 B");
        assert_eq!(byte_label(318_400_000), "303.6 MB");
        assert_eq!(byte_label(u64::MAX), "16.0 EB");
    }
}
