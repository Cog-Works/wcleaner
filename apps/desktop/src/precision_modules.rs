//! Native Precision module surfaces. Discovery and operations remain in the host.
//!
//! Spacing follows the content tree: 4 between a name and its metadata, 8 inside
//! a control cluster, 12 between peer cells, 16 between grouped surfaces and
//! 20 at the boundary of a page. Borders and hairlines are strokes, not gaps.
use super::*;
use crate::precision::{
    action, colors, control, dither, icon, mono, phrase as copy, primary, rule as line, space,
};
use wcleaner_core::resources::trf;
use zgx::container_query::Query;

mod apps;
mod archive;
mod clean;
mod settings;
mod system;
mod trace;

pub(super) use apps::{browser_extensions_list, hunter_windows_list, windows_apps_list};
pub(super) use archive::{backup_list, operation_history_list};
pub(super) use clean::{browser_privacy_list, junk_files_list};
pub(super) use settings::settings_view;
pub(super) use system::{autoruns_list, windows_tools_list};
pub(super) use trace::trace_logs_list;

fn narrow(width: f64) -> Query {
    Query::new().max_w(scaled_font(width))
}

fn title(label: impl Into<String>) -> View {
    text(label)
        .text_wrap(true)
        .text_size(scaled_font(13.))
        .font_weight(500)
        .text_color(rgb(colors().primary))
}

fn note(label: impl Into<String>) -> View {
    text(label)
        .text_wrap(true)
        .text_size(scaled_font(12.))
        .text_color(rgb(colors().secondary))
}

fn page(
    heading: impl Into<String>,
    summary: impl Into<String>,
    tools: Option<View>,
    offset: Signal<f32>,
    content: View,
) -> View {
    let c = colors();
    let mut header = row()
        .id("module-header")
        .w_full()
        .min_h(68.)
        .items_center()
        .px(space::SECTION)
        .py(space::GROUP)
        .gap(space::GROUP)
        .when_container(narrow(824.), |s| {
            s.flex_col().items_start().gap(space::RELATED)
        })
        .child(
            column()
                .min_w(0.)
                .grow()
                .gap(space::TIGHT)
                .when_container(narrow(824.), |s| s.w_full())
                .child(
                    text(heading)
                        .text_size(scaled_font(16.))
                        .font_weight(600)
                        .text_color(rgb(c.primary)),
                )
                .child(note(summary)),
        );
    if let Some(tools) = tools {
        header = header.child(tools);
    }
    // Scroll the whole page (not just its last list) so the actions, labels
    // and diagnostic messages stay reachable even at 200% text size.
    column()
        .w_full()
        .h_full()
        .container()
        .text_wrap(true)
        .overflow_hidden()
        .child(
            scroll(offset)
                .id("module-scroll")
                .w_full()
                .h_full()
                .scrollbar(true)
                .child(
                    column()
                        .w_full()
                        .shrink_0()
                        .child(header)
                        .child(line())
                        .child(column().w_full().p(space::SECTION).child(content)),
                ),
        )
}

fn stack() -> View {
    column().w_full().gap(space::PANEL)
}

fn card() -> View {
    let c = colors();
    column()
        .w_full()
        .rounded(space::GROUP)
        .border_1()
        .border_color(rgb(c.border))
        .bg(rgb(c.surface))
        .overflow_hidden()
}

fn grid(cols: u16) -> View {
    let grid = div().w_full().grid().grid_cols(cols).gap(space::GROUP);
    let grid = if cols > 2 {
        grid.when_container(narrow(1000.), |s| s.grid_cols(2))
    } else {
        grid
    };
    grid.when_container(narrow(688.), |s| s.grid_cols(1))
}

fn item() -> View {
    row()
        .w_full()
        .min_h(60.)
        .items_center()
        .gap(space::GROUP)
        .px(space::PANEL)
        .py(space::GROUP)
        .when_container(narrow(744.), |s| {
            s.flex_col().items_start().gap(space::RELATED)
        })
}

fn identity() -> View {
    column()
        .grow()
        .min_w(0.)
        .gap(space::TIGHT)
        .when_container(narrow(744.), |s| s.w_full())
}

fn cluster() -> View {
    row()
        .items_center()
        .flex_wrap()
        .gap(space::RELATED)
        .when_container(narrow(744.), |s| s.w_full())
}

fn badge(label: impl Into<String>, fg: u32, bg: u32) -> View {
    row()
        .items_center()
        .px(space::RELATED)
        .py(space::TIGHT)
        .bg(rgb(bg))
        .rounded(space::TIGHT)
        .child(mono(label, 10., fg))
}

fn active_badge(label: impl Into<String>, enabled: bool) -> View {
    let c = colors();
    if enabled {
        badge(label, c.safe, c.safe_soft)
    } else {
        badge(label, c.secondary, c.elevated)
    }
}

fn choice(label: impl Into<String>, selected: bool) -> View {
    let c = colors();
    button()
        .px(space::GROUP)
        .py(space::RELATED)
        .rounded(space::RELATED)
        .border_1()
        .bg(rgb(if selected { c.accent_soft } else { c.elevated }))
        .border_color(rgb(if selected { c.accent } else { c.border }))
        .items_center()
        .justify_center()
        .selected_when(move || selected)
        .child(
            text(label)
                .text_wrap(true)
                .text_size(scaled_font(12.))
                .font_weight(500)
                .text_color(rgb(if selected { c.primary } else { c.secondary })),
        )
}

// Keep the visual and accessible names for irreversible actions explicit.
// The host still requires a second click bound to the exact target identity.
fn confirm(label: String, armed: bool) -> View {
    if armed {
        let c = colors();
        control(&label, false)
            .border_color(rgb(c.danger))
            .bg(rgb(c.danger_soft))
            .child(
                text(label)
                    .font_weight(600)
                    .text_size(scaled_font(12.))
                    .text_color(rgb(c.danger)),
            )
    } else {
        action(label)
    }
}

fn approval_key(revision: u64, scope: &str) -> String {
    format!("precision:{revision}:{scope}")
}

// This gate inspects the active selection again at dispatch, not only during
// rendering. A queued second click on the initial prompt cannot grant consent.
fn consume_confirmation(
    selection: &Signal<Option<String>>,
    key: &str,
    rendered_armed: bool,
    rendered_revision: u64,
    current_revision: u64,
    busy: bool,
) -> bool {
    if busy || current_revision != rendered_revision {
        return false;
    }
    if !rendered_armed {
        selection.set(Some(key.to_owned()));
        return false;
    }
    if !selection.with_untracked(|active| active.as_deref() == Some(key)) {
        return false;
    }
    selection.set(None);
    true
}

fn guarded(
    exec: &Option<Rc<DesktopExec>>,
    selection: &Signal<Option<String>>,
    scope: String,
    labels: [String; 2],
    allowed: bool,
    approved: impl FnMut(&DesktopExec) + 'static,
) -> View {
    guarded_control(exec, selection, scope, labels, allowed, confirm, approved)
}

/// Key the armed control to one display generation *and* one operation.
/// A stale callback, a second event queued before the confirm caption was
/// painted, or a refresh that recycles an ID cannot consume old consent.
fn guarded_control(
    exec: &Option<Rc<DesktopExec>>,
    selection: &Signal<Option<String>>,
    scope: String,
    labels: [String; 2],
    allowed: bool,
    render: impl FnOnce(String, bool) -> View,
    mut approved: impl FnMut(&DesktopExec) + 'static,
) -> View {
    let Some(exec) = exec.clone().filter(|_| allowed) else {
        return render(labels[0].clone(), false).disabled(true);
    };
    let generation = exec.data.with_untracked(|data| data.revision);
    let key = approval_key(generation, &scope);
    let selection = selection.clone();
    let armed = selection.with_untracked(|active| active.as_deref() == Some(&key));
    render(labels[usize::from(armed)].clone(), armed).on_click(move || {
        if consume_confirmation(
            &selection,
            &key,
            armed,
            generation,
            exec.data.with_untracked(|data| data.revision),
            exec.running.with_untracked(|busy| *busy),
        ) {
            approved(&exec);
        }
    })
}

fn records(rows: Vec<View>, search: &str, language: &str) -> View {
    let c = colors();
    if rows.is_empty() {
        let message = if search.is_empty() {
            copy(
                language,
                "No entries available. Refresh to check again.",
                "Keine Einträge verfügbar. Erneut aktualisieren.",
            )
        } else {
            copy(
                language,
                "No results for this search. Try a different filter.",
                "Keine Treffer. Ändern Sie den Suchfilter.",
            )
        };
        return card().p(space::SECTION).child(
            cluster()
                .child(icon("search", c.secondary, 16.))
                .child(note(message)),
        );
    }
    let mut list = card();
    for (i, entry) in rows.into_iter().enumerate() {
        if i != 0 {
            list = list.child(line());
        }
        list = list.child(entry);
    }
    list
}

// UTC rather than the machine's current offset: historical DST is not known
// here. Split into Gregorian 400-year cycles, starting from 1 March 0000.
fn utc(seconds: u64) -> String {
    if seconds == 0 {
        return "—".into();
    }
    if seconds > 253_402_300_799 {
        return format!("{seconds} s");
    }
    let days = seconds / 86_400 + 719_468;
    let era = days / 146_097;
    let day_in_era = days % 146_097;
    let year_in_era =
        (day_in_era - day_in_era / 1460 + day_in_era / 36_524 - day_in_era / 146_096) / 365;
    let day_of_year = day_in_era - (365 * year_in_era + year_in_era / 4 - year_in_era / 100);
    let march_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * march_month + 2) / 5 + 1;
    let month = if march_month < 10 {
        march_month + 3
    } else {
        march_month - 9
    };
    let year = era * 400 + year_in_era + u64::from(month < 3);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02} UTC",
        seconds / 3600 % 24,
        seconds / 60 % 60
    )
}

fn size(bytes: u64) -> String {
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut value = bytes as f64;
    let mut unit = "B";
    for next in ["KiB", "MiB", "GiB", "TiB", "PiB", "EiB"] {
        if value < 1024. {
            break;
        }
        value /= 1024.;
        unit = next;
    }
    format!("{value:.1} {unit}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn confirmation_is_explicit_single_use_and_bound_to_the_selected_target() {
        let runtime = zgx::reactive::Runtime::new();
        let selection = runtime.signal(None);
        let item = approval_key(7, "backup:item:1");
        let operation = approval_key(7, "backup:operation:1");
        let click = |key: &str, armed, revision, busy| {
            consume_confirmation(&selection, key, armed, 7, revision, busy)
        };

        assert!(!click(&item, false, 7, false));
        assert!(!click(&item, false, 7, false)); // queued before redraw
        assert!(!click(&item, true, 8, false)); // stale inventory
        assert!(!click(&item, true, 7, true)); // busy worker
        assert!(!click(&operation, false, 7, false));
        assert!(!click(&item, true, 7, false)); // target changed
        assert!(click(&operation, true, 7, false));
        assert!(selection.get().is_none());
        assert!(!click(&operation, true, 7, false));
    }

    #[test]
    fn sizes_do_not_hide_small_or_large_targets() {
        assert_eq!(size(0), "0 B");
        assert_eq!(size(1023), "1023 B");
        assert_eq!(size(1024), "1.0 KiB");
        assert_eq!(size(3 * 1024 * 1024 / 2), "1.5 MiB");
        assert_eq!(size(u64::MAX), "16.0 EiB");
    }

    #[test]
    fn timestamps_are_utc_or_explicitly_unknown() {
        assert_eq!(utc(0), "—");
        assert_eq!(utc(1), "1970-01-01 00:00 UTC");
        assert_eq!(utc(951_782_400), "2000-02-29 00:00 UTC");
        assert_eq!(utc(253_402_300_799), "9999-12-31 23:59 UTC");
        assert!(utc(u64::MAX).ends_with(" s"));
    }

    #[test]
    fn german_and_english_fallback() {
        assert_eq!(copy("de-AT", "Backups", "Sicherungen"), "Sicherungen");
        assert_eq!(copy("fr", "Backups", "Sicherungen"), "Backups");
    }
}
