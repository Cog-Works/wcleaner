//! Native Precision module surfaces. Discovery and operations remain in the host.
//!
//! Spacing follows the content tree: 4 between a name and its metadata, 8 inside
//! a control cluster, 16 between peer cells, 24 between grouped surfaces and
//! a 32 × 36 page inset. Borders and hairlines are strokes, not gaps.
use super::*;
use crate::precision::{action, colors, control, icon, mono, phrase as copy, rule as line, space};
use wcleaner_core::resources::trf;
use zgx::container_query::Query;

mod apps;
mod archive;
mod clean;
mod privacy;
mod settings;
mod system;
mod trace;

pub(super) use apps::{browser_extensions_list, hunter_windows_list, windows_apps_list};
pub(super) use archive::{backup_list, operation_history_list};
pub(super) use clean::junk_files_list;
use clean::{cleanup_footer, sector_card};
pub(crate) use clean::{
    file_kind, junk_selection, kind_dot, kind_heading, kind_name, open_temp_folder, sweep_workspace,
};
pub(super) use privacy::browser_privacy_list;
pub(super) use settings::settings_view;
pub(super) use system::{autoruns_list, windows_tools_list};
pub(super) use trace::trace_logs_list;

fn narrow(width: f64) -> Query {
    Query::new().max_w(scaled_font(width))
}

fn title(label: impl Into<String>) -> View {
    text(label)
        .text_wrap(true)
        .text_size(scaled_font(16.))
        .font_weight(500)
        .text_color(rgb(colors().primary))
}

fn note(label: impl Into<String>) -> View {
    text(label)
        .text_wrap(true)
        .text_size(scaled_font(13.))
        .text_color(rgb(colors().secondary))
}

fn headline(label: impl Into<String>, size: f64) -> View {
    crate::precision::heading(label, size).text_wrap(true)
}

pub(crate) fn icon_action(name: &str, label: impl Into<String>, accent: bool) -> View {
    let c = colors();
    let label = label.into();
    let foreground = if accent { c.on_accent() } else { c.primary };
    control(&label, accent)
        .child(icon(name, foreground, 17.))
        .child(
            text(label)
                .text_wrap(true)
                .text_size(scaled_font(14.))
                .font_weight(600),
        )
}

pub(crate) fn page(
    summary: impl Into<String>,
    tools: Option<View>,
    offset: Signal<f32>,
    content: View,
) -> View {
    let mut header = row()
        .id("module-header")
        .w_full()
        .min_h(36.)
        .items_center()
        .gap(space::GROUP)
        .when_container(narrow(856.), |s| {
            s.flex_col().items_start().gap(space::RELATED)
        })
        .child(
            column()
                .min_w(0.)
                .grow()
                .gap(space::TIGHT)
                .when_container(narrow(856.), |s| s.w_full())
                .child(note(summary).text_size(scaled_font(14.))),
        );
    if let Some(tools) = tools {
        header = header.child(tools);
    }
    // Scroll the whole page so actions and diagnostics stay reachable even
    // with enlarged type. Only the major outer gutter collapses on narrow views.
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
                .scrollbar_style(crate::precision::rail())
                .child(
                    stack()
                        .shrink_0()
                        .px(space::GUTTER)
                        .py(space::LARGE)
                        .when_container(narrow(824.), |s| s.p(space::PANEL).gap(space::PANEL))
                        .child(header)
                        .child(content),
                ),
        )
}

fn stack() -> View {
    column().w_full().gap(space::PAGE)
}

fn card() -> View {
    let c = colors();
    column()
        .w_full()
        .rounded(space::PANEL)
        .border_1()
        .border_color(rgb(c.border))
        .bg(c.fill(c.surface))
        .overflow_hidden()
}

fn identity() -> View {
    column().grow().min_w(0.).gap(space::RELATED)
}

fn cluster() -> View {
    row().items_center().flex_wrap().gap(space::RELATED)
}

fn badge(label: impl Into<String>, fg: u32, bg: u32) -> View {
    row()
        .items_center()
        .min_h(26.)
        .gap(space::TIGHT)
        .px(space::RELATED)
        .py(space::TIGHT)
        .bg(colors().fill(bg))
        .rounded(6.)
        .child(
            note(label)
                .text_size(scaled_font(12.))
                .font_weight(500)
                .text_color(rgb(fg)),
        )
}

fn seal(label: impl Into<String>, glyph: &str, fg: u32, bg: u32) -> View {
    row()
        .items_center()
        .min_h(26.)
        .gap(space::TIGHT)
        .px(space::RELATED)
        .py(space::TIGHT)
        .bg(colors().fill(bg))
        .rounded(6.)
        .child(icon(glyph, fg, 14.))
        .child(
            note(label)
                .text_size(scaled_font(12.))
                .font_weight(500)
                .text_color(rgb(fg)),
        )
}

fn active_badge(label: impl Into<String>, enabled: bool) -> View {
    let c = colors();
    if enabled {
        seal(label, "circle-check", c.safe, c.safe_soft)
    } else {
        badge(label, c.secondary, c.elevated)
    }
}

fn count_badge(count: usize) -> View {
    let c = colors();
    badge(count.to_string(), c.secondary, c.elevated)
}

fn choice(label: impl Into<String>, selected: bool) -> View {
    let c = colors();
    let rest = c.fill(if selected { c.selected } else { c.sidebar });
    choice_on(label, selected, rest)
}

/// One of a set where exactly one is current; see `tabs`.
fn choice_in(glide: &crate::motion::Glide, label: impl Into<String>, selected: bool) -> View {
    let c = colors();
    let rest = glide.rest(selected, c.fill(c.selected));
    glide.follow(choice_on(label, selected, rest), move || selected)
}

fn choice_on(label: impl Into<String>, selected: bool, rest: zgx::scene::Color) -> View {
    let c = colors();
    let face = button()
        .px(space::GROUP)
        .py(space::TIGHT)
        .min_h(30.)
        .rounded(6.)
        .border(if c.contrast() && selected { 1. } else { 0. })
        .bg(rest)
        .border_color(rgb(c.primary))
        .items_center()
        .justify_center()
        .selected_when(move || selected)
        .focus(move |s| s.outline(2., rgb(c.accent)).outline_offset(-2.));
    let over = if selected { rest } else { c.fill(c.hover) };
    crate::motion::touch(face, rest, (over, 6.)).child(
        text(label)
            .text_wrap(true)
            .text_size(scaled_font(13.))
            .font_weight(500)
            .text_color(rgb(if selected { c.primary } else { c.secondary })),
    )
}

/// Lines are white in high contrast, where a white knob would vanish on them.
fn switch_track(on: bool) -> u32 {
    let c = colors();
    match on {
        true => c.accent,
        false if c.contrast() => c.canvas,
        false => c.strong,
    }
}

/// Tabs whose highlight slides to the current one. The name has to be unique,
/// because it finds the position again when a choice remounts the page.
fn sliding_tabs(name: &str) -> (crate::motion::Glide, View) {
    let c = colors();
    let glide = crate::motion::glide(name, 0);
    let bar = glide.host(tabs(), c.fill(c.selected), 6.);
    (glide, bar)
}

fn tabs() -> View {
    let c = colors();
    cluster()
        .gap(space::TIGHT)
        .bg(c.fill(c.sidebar))
        .border_1()
        .border_color(rgb(c.border))
        .rounded(9.)
        .p(space::TIGHT)
        .align_self(zgx::scene::Align::Start)
}

fn notice(glyph: &str, ink: u32, label: impl Into<String>) -> View {
    row()
        .w_full()
        .items_center()
        .gap(space::RELATED)
        .px(space::TIGHT)
        .py(space::RELATED)
        .child(icon(glyph, ink, 17.))
        .child(note(label).grow().min_w(0.))
}

// The four shades also index the corresponding sectors in the sweep.
fn swatch(index: usize) -> (u32, u32) {
    let c = colors();
    let index = index % 4;
    let (ink, shade) = [
        (c.accent, 0x3b2722),
        (c.peach, 0x382d26),
        (c.lavender, 0x2e283f),
        (c.blue, 0x222d45),
    ][index];
    let shade = if c.canvas == 0x101115 {
        shade
    } else if c.contrast() {
        c.elevated
    } else {
        [c.accent_soft, 0xfef0e2, 0xefe8ff, 0xe5efff][index]
    };
    (ink, shade)
}

fn glyph_tile(glyph: &str, index: usize, edge: f32) -> View {
    let (ink, shade) = swatch(index);
    row()
        .size(edge, edge)
        .shrink_0()
        .rounded(10.)
        .items_center()
        .justify_center()
        .bg(rgb(shade))
        .child(icon(glyph, ink, edge * 0.5))
}

fn legend(label: impl Into<String>, ink: u32) -> View {
    row()
        .items_center()
        .gap(space::RELATED)
        .child(div().size(10., 10.).shrink_0().rounded(2.).bg(rgb(ink)))
        .child(note(label))
}

/// Weights share only the area left after gaps. Zero values never claim a
/// colored segment; an empty/unknown total is not presented as usage.
fn distribution(items: &[(u64, u32)]) -> View {
    let mut bar = row().w_full().h(14.).gap(space::TIGHT).accessible_hidden();
    for &(value, ink) in items {
        if value > 0 {
            bar = bar.child(
                div()
                    .flex_basis(0.)
                    .flex_grow(value as f32)
                    .h_full()
                    .rounded(3.)
                    .bg(rgb(ink)),
            );
        }
    }
    bar
}

const TABLE_FOLD: f64 = 944.;
const STATUS_WIDTH: f64 = 148.;
const LAUNCH_WIDTH: f64 = 132.;

fn table_cell(width: f64) -> View {
    column()
        .items_start()
        .w(scaled_font(width))
        .min_w(0.)
        .when_container(narrow(TABLE_FOLD), |s| s.w_full())
}

fn table_header(labels: [&str; 3], middle: f64, launch: bool) -> View {
    let c = colors();
    let mut header = row()
        .w_full()
        .min_h(48.)
        .px(space::PAGE)
        .py(space::RELATED)
        .items_center()
        .gap(space::PANEL)
        .bg(c.fill(c.elevated))
        .when_container(narrow(TABLE_FOLD), |s| s.hidden())
        .child(
            note(labels[0])
                .font_weight(500)
                .grow()
                .flex_basis(0.)
                .min_w(0.),
        )
        .child(table_cell(middle).child(note(labels[1]).font_weight(500)))
        .child(table_cell(STATUS_WIDTH).child(note(labels[2]).font_weight(500)));
    if launch {
        header = header.child(table_cell(LAUNCH_WIDTH));
    }
    header
}

fn record() -> View {
    row()
        .w_full()
        .min_h(108.)
        .bg(colors().fill(colors().sidebar))
        .items_center()
        .gap(space::PANEL)
        .px(space::PAGE)
        .py(space::PANEL)
        .when_container(narrow(TABLE_FOLD), |s| {
            s.flex_col()
                .items_start()
                .gap(space::RELATED)
                .p(space::PANEL)
        })
}

fn record_identity(tile: View, info: View) -> View {
    row()
        .items_center()
        .gap(space::PANEL)
        .grow()
        .min_w(0.)
        .flex_basis(0.)
        .when_container(narrow(TABLE_FOLD), |s| {
            s.w_full().flex_basis(zgx::layout::Length::Auto)
        })
        .child(tile)
        .child(info)
}

fn table(header: View, rows: Vec<View>, search: &str, language: &str) -> View {
    if rows.is_empty() {
        return records(rows, search, language);
    }
    let mut panel = card().child(header);
    for (i, entry) in rows.into_iter().enumerate() {
        if i != 0 {
            panel = panel.child(line());
        }
        panel = panel.child(entry);
    }
    panel
}

/// Keep the graphic and its hit targets in one coordinate system. Quantize
/// resize to the layout unit; selecting an item never remounts the dial.
pub(crate) fn instrument(max_diameter: f32, render: impl Fn(f32) -> View + 'static) -> View {
    component(move |cx| {
        let viewport = cx.state(None::<Signal<(f32, f32)>>);
        let slot = viewport.clone();
        column()
            .w_full()
            .items_center()
            .min_w(0.)
            .shrink_0()
            .on_mount(move |node| {
                slot.mutate(|size| {
                    *size = node.observe_size();
                    true
                });
            })
            .child(switch(
                move || {
                    let width = viewport
                        .with(|size| size.as_ref().map(Signal::get))
                        .map(|size| size.0)
                        .filter(|width| *width > 0.)
                        .unwrap_or(max_diameter);
                    (width.min(max_diameter) / space::UNIT).floor().max(1.) as usize
                },
                move |units, _| render(units as f32 * space::UNIT),
            ))
    })
}

/// [`instrument`] for a pane of its own: as large as both sides allow.
pub(crate) fn fitted(max_diameter: f32, render: impl Fn(f32) -> View + 'static) -> View {
    component(move |cx| {
        let viewport = cx.state(None::<Signal<(f32, f32)>>);
        let slot = viewport.clone();
        column()
            .w_full()
            .h_full()
            .min_w(0.)
            .min_h(0.)
            .items_center()
            .justify_center()
            .on_mount(move |node| {
                slot.mutate(|size| {
                    *size = node.observe_size();
                    true
                });
            })
            .child(switch(
                move || {
                    let (width, height) = viewport
                        .with(|size| size.as_ref().map(Signal::get))
                        .unwrap_or_default();
                    (width.min(height).min(max_diameter) / space::UNIT).floor() as usize
                },
                move |units, _| {
                    if units == 0 {
                        return div();
                    }
                    render(units as f32 * space::UNIT)
                },
            ))
    })
}

pub(crate) fn split() -> View {
    row()
        .w_full()
        .min_w(0.)
        .gap(space::PAGE)
        .items_start()
        .when_container(narrow(1072.), |s| s.flex_col().gap(space::PANEL))
}

pub(crate) fn split_body() -> View {
    column()
        .min_w(0.)
        .grow()
        .flex_basis(0.)
        .when_container(narrow(1072.), |s| {
            s.w_full().flex_basis(zgx::layout::Length::Auto)
        })
}

// Anchor dates and event markers to the same card top; UTC is the only
// timezone the journal can prove without historical offset information.
fn event(epoch: u64, index: usize, count: usize, card: View, language: &str) -> View {
    let c = colors();
    let stamp = local(epoch);
    let (date, clock) = stamp.split_once(' ').unwrap_or((&stamp, ""));
    let date = column()
        .w(scaled_font(184.))
        .pt(space::PAGE)
        .gap(space::RELATED)
        .when_container(narrow(952.), |s| s.flex_row().flex_wrap().w_full().pt(0.))
        .child(title(journal_date(date, language)).text_size(scaled_font(15.)))
        .child(note(clock.to_owned()).text_color(rgb(c.muted)));
    let mut rail = column()
        .w(20.)
        .items_center()
        .gap(space::TIGHT)
        .shrink_0()
        .when_container(narrow(952.), |s| s.hidden())
        .child(
            div()
                .w(1.)
                .h(25.)
                .bg(c.fill(if index == 0 { c.panel } else { c.border })),
        )
        .child(
            row()
                .size(16., 16.)
                .rounded(8.)
                .items_center()
                .justify_center()
                .bg(rgb(c.accent_soft))
                .child(div().size(8., 8.).rounded(4.).bg(rgb(c.accent))),
        );
    if index + 1 < count {
        rail = rail.child(div().w(1.).grow().bg(rgb(c.border)));
    }
    row()
        .w_full()
        .gap(space::PAGE)
        .when_container(narrow(952.), |s| s.flex_col().gap(space::RELATED))
        .child(date)
        .child(rail.accessible_hidden())
        .child(
            column()
                .grow()
                .min_w(0.)
                .flex_basis(0.)
                .pb(space::SECTION)
                .when_container(narrow(952.), |s| {
                    s.w_full().flex_basis(zgx::layout::Length::Auto)
                })
                .child(card),
        )
}

fn timeline(
    title: &str,
    key: View,
    events: Vec<View>,
    search: &str,
    language: &str,
    policy: &str,
) -> View {
    let c = colors();
    let empty = events.is_empty();
    let mut body = stack().child(
        cluster()
            .w_full()
            .min_h(40.)
            .gap(space::GROUP)
            .child(headline(title, 21.))
            .child(count_badge(events.len()))
            .child(div().grow())
            .child(key),
    );
    if empty {
        body = body.child(records(events, search, language));
    } else {
        body = body.child(column().w_full().children_vec(events));
    }
    body.child(
        column()
            .w_full()
            .gap(space::RELATED)
            // Line up with the entries, or with the page when there are none.
            .pl(if empty {
                0.
            } else {
                10. * space::PAGE + space::GROUP
            })
            .when_container(narrow(952.), |s| s.pl(0.))
            .child(line())
            .child(notice("info", c.secondary, policy)),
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
                "Nothing to show yet. Press F5 to check again.",
                "Noch keine Einträge. Mit F5 erneut prüfen.",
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

fn journal_date(date: &str, language: &str) -> String {
    let mut parts = date.split('-');
    let (Some(year), Some(month), Some(day)) = (parts.next(), parts.next(), parts.next()) else {
        return date.to_owned();
    };
    let month_names = [
        ("Jan", "Jan."),
        ("Feb", "Feb."),
        ("Mar", "März"),
        ("Apr", "Apr."),
        ("May", "Mai"),
        ("Jun", "Juni"),
        ("Jul", "Juli"),
        ("Aug", "Aug."),
        ("Sep", "Sept."),
        ("Oct", "Okt."),
        ("Nov", "Nov."),
        ("Dec", "Dez."),
    ];
    let Some((en, de)) = month
        .parse::<usize>()
        .ok()
        .and_then(|m| m.checked_sub(1))
        .and_then(|m| month_names.get(m))
    else {
        return date.to_owned();
    };
    let day = day.trim_start_matches('0');
    if language.split('-').next() == Some("de") {
        format!("{day}. {de} {year}")
    } else {
        format!("{en} {day}, {year}")
    }
}

// UTC rather than the machine's current offset: historical DST is not known
// here. Split into Gregorian 400-year cycles, starting from 1 March 0000.
/// The hour on this PC's clock, from 0 to 23.
pub(crate) fn hour() -> u64 {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |time| time.as_secs());
    let shift = wcleaner_windows::local_offset_seconds(now).unwrap_or(0);
    now.saturating_add_signed(shift) / 3600 % 24
}

/// The time on this PC's clock. Falls back to UTC, which says so.
fn local(seconds: u64) -> String {
    match wcleaner_windows::local_offset_seconds(seconds) {
        Some(offset) if seconds > 0 => utc(seconds.saturating_add_signed(offset))
            .trim_end_matches(" UTC")
            .to_owned(),
        _ => utc(seconds),
    }
}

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

pub(crate) fn size(bytes: u64) -> String {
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
        assert_eq!(journal_date("2026-12-01", "en"), "Dec 1, 2026");
        assert_eq!(journal_date("2026-12-01", "de-DE"), "1. Dez. 2026");
        assert_eq!(journal_date("—", "en"), "—");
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
