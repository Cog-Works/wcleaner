use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    rc::Rc,
    sync::OnceLock,
    time::{SystemTime, UNIX_EPOCH},
};
use wcleaner_core::resources::tr;
use wcleaner_exporters::list::{column_value, format_size};

use super::precision::{
    action, bottom_edge, caption, colors, control, heading, icon, mono, phrase, rule, space,
};
#[cfg(test)]
use wcleaner_core::inventory_view::project_inventory;
use wcleaner_core::{
    InstallEntry,
    inventory_view::{
        InventoryColumn, InventoryEntryMetadata, InventoryGroupMode, InventoryListRow,
        InventoryMergeSummary, InventoryProjection, InventoryProjectionCache, InventoryRow,
        InventorySortDirection, InventoryViewMode, InventoryViewState, InventoryViewStateWriter,
        InventoryVisualRow, inventory_empty_state_message,
    },
};
use zgx::{compose::prelude::*, container_query::Query, reactive::Signal, semantics::Role};
#[cfg(any(windows, test))]
mod icons;
#[cfg(windows)]
pub(super) use icons::ProgramIcons;
mod inspector;
mod table;
mod toolbar;

pub(super) fn initial_state(state: InventoryViewState) -> InventoryViewState {
    // Only a new profile gets the Precision column set. Leave saved layouts,
    // comments, first-seen timestamps and individual filter choices alone.
    if state != InventoryViewState::default() {
        return state;
    }
    use InventoryColumn::*;
    InventoryViewState {
        group_mode: InventoryGroupMode::None,
        sort_column: Size,
        sort_direction: InventorySortDirection::Descending,
        visible_columns: vec![Name, Size, Version, InstallationDate, AccountScope],
        ..state
    }
}

use super::{
    DesktopExec, execute_vendor_uninstall_entry, match_catalog_entry, scaled_font,
    spawn_desktop_operation,
};

fn now_epoch_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

thread_local! {
    static INVENTORY_PROJECTION_CACHE: RefCell<InventoryProjectionCache> =
        RefCell::new(InventoryProjectionCache::default());
}

fn with_projection_cache<R>(action: impl FnOnce(&mut InventoryProjectionCache) -> R) -> R {
    INVENTORY_PROJECTION_CACHE.with(|cache| action(&mut cache.borrow_mut()))
}

static VIEW_STATE_WRITER: OnceLock<Result<InventoryViewStateWriter, String>> = OnceLock::new();

fn view_state_writer() -> Result<&'static InventoryViewStateWriter, String> {
    VIEW_STATE_WRITER
        .get_or_init(|| {
            let path = wcleaner_core::inventory_view::inventory_view_state_path()
                .ok_or_else(|| "LOCALAPPDATA is unavailable".to_string())?;
            InventoryViewStateWriter::spawn(path)
        })
        .as_ref()
        .map_err(Clone::clone)
}

pub(super) fn queue_inventory_view_state_save(state: InventoryViewState) -> Result<(), String> {
    view_state_writer()?.submit(state);
    Ok(())
}

pub(super) fn take_inventory_view_state_save_error() -> Option<String> {
    VIEW_STATE_WRITER.get()?.as_ref().ok()?.take_error()
}

/// Finish any coalesced preference write before the window closes so the last
/// choice survives a restart.
pub(super) fn flush_inventory_view_state_save() {
    if let Some(Ok(writer)) = VIEW_STATE_WRITER.get() {
        writer.wait_idle();
    }
}

/// Compact switch key for the saved view. Big first-seen maps are excluded:
/// they only change together with the inventory snapshot revision.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct InventoryViewKey {
    view_mode: InventoryViewMode,
    sort_column: InventoryColumn,
    sort_direction: InventorySortDirection,
    group_mode: InventoryGroupMode,
    visible_columns: Vec<InventoryColumn>,
    include_hidden: bool,
    include_system: bool,
    new_only: bool,
    updates_only: bool,
    comments: BTreeMap<String, String>,
    custom_groups: BTreeMap<String, String>,
    selected_ids: BTreeSet<String>,
}

pub(super) fn view_state_key(state: &InventoryViewState) -> InventoryViewKey {
    InventoryViewKey {
        view_mode: state.view_mode,
        sort_column: state.sort_column,
        sort_direction: state.sort_direction,
        group_mode: state.group_mode,
        visible_columns: state.visible_columns.clone(),
        include_hidden: state.include_hidden,
        include_system: state.include_system,
        new_only: state.new_only,
        updates_only: state.updates_only,
        comments: state.comments.clone(),
        custom_groups: state.custom_groups.clone(),
        selected_ids: state.selected_ids.clone(),
    }
}

fn persist_view_state(state: InventoryViewState, status: &Signal<String>) {
    if let Err(error) = queue_inventory_view_state_save(state) {
        status.set(format!("Inventory view preference was not saved: {error}"));
    }
}

fn mutate_view_state(
    view_state: &Signal<InventoryViewState>,
    status: &Signal<String>,
    persist: bool,
    mutate: impl FnOnce(&mut InventoryViewState),
) {
    let current = view_state.with_untracked(Clone::clone);
    let mut next = current.clone();
    mutate(&mut next);
    let saved = if persist && crate::fixture::current().is_none() && next != current {
        Some(next.clone())
    } else {
        None
    };
    view_state.set(next);
    if let Some(state) = saved {
        persist_view_state(state, status);
    }
}

fn try_mutate_view_state(
    view_state: &Signal<InventoryViewState>,
    status: &Signal<String>,
    mutate: impl FnOnce(&mut InventoryViewState) -> Result<(), String>,
) -> bool {
    let current = view_state.with_untracked(Clone::clone);
    let mut next = current.clone();
    if let Err(error) = mutate(&mut next) {
        status.set(error);
        return false;
    }
    let saved = if crate::fixture::current().is_none() && next != current {
        Some(next.clone())
    } else {
        None
    };
    view_state.set(next);
    if let Some(state) = saved {
        persist_view_state(state, status);
    }
    true
}

fn mode_name(mode: InventoryViewMode, language: &str) -> String {
    match mode {
        InventoryViewMode::Details => tr(language, "programs.details"),
        InventoryViewMode::List => tr(language, "programs.mode-list"),
        InventoryViewMode::Icons => tr(language, "programs.mode-icons"),
    }
}

fn group_mode_name(mode: InventoryGroupMode, language: &str) -> String {
    match mode {
        InventoryGroupMode::None => tr(language, "programs.group-none"),
        InventoryGroupMode::NewInstalls => tr(language, "programs.group-new"),
        InventoryGroupMode::Publisher => tr(language, "programs.group-publisher"),
        InventoryGroupMode::Type => tr(language, "programs.group-type"),
        InventoryGroupMode::AccountScope => tr(language, "programs.group-scope"),
        InventoryGroupMode::Custom => tr(language, "programs.group-custom"),
    }
}

fn next_group_mode(mode: InventoryGroupMode) -> InventoryGroupMode {
    match mode {
        InventoryGroupMode::NewInstalls => InventoryGroupMode::None,
        InventoryGroupMode::None => InventoryGroupMode::Publisher,
        InventoryGroupMode::Publisher => InventoryGroupMode::Type,
        InventoryGroupMode::Type => InventoryGroupMode::AccountScope,
        InventoryGroupMode::AccountScope => InventoryGroupMode::Custom,
        InventoryGroupMode::Custom => InventoryGroupMode::NewInstalls,
    }
}

fn next_sort_column(column: InventoryColumn) -> InventoryColumn {
    let position = InventoryColumn::ALL
        .iter()
        .position(|candidate| *candidate == column)
        .unwrap_or(0);
    InventoryColumn::ALL[(position + 1) % InventoryColumn::ALL.len()]
}

fn column_label(column: InventoryColumn, language: &str) -> String {
    let key = match column {
        InventoryColumn::Name => "column.name",
        InventoryColumn::Size => "column.size",
        InventoryColumn::Version => "column.version",
        InventoryColumn::Type => "column.type",
        InventoryColumn::InstallationDate => "column.installation-date",
        InventoryColumn::Company => "column.company",
        InventoryColumn::Comment => "programs.comment",
        InventoryColumn::UninstallString => "column.uninstall-string",
        InventoryColumn::RegistryKey => "column.registry-key",
        InventoryColumn::Website => "programs.website",
        InventoryColumn::AccountScope => "column.scope",
        InventoryColumn::ProductId => "column.product-id",
    };
    tr(language, key)
}

fn visible_rows(projection: &InventoryProjection) -> impl Iterator<Item = &InventoryRow> {
    projection.rows.iter().filter_map(|item| match item {
        InventoryListRow::Entry(row) => Some(row.as_ref()),
        InventoryListRow::GroupHeader { .. } => None,
    })
}

pub(super) fn detail_candidate<'a>(
    projection: &'a InventoryProjection,
    focused: Option<&str>,
) -> Option<&'a InventoryRow> {
    // Match the F2 review shortcut. A filtered-out / removed row is never a
    // hidden target, and checking many items never arms a vendor operation.
    visible_rows(projection)
        .find(|r| Some(r.entry.stable_id.as_str()) == focused)
        .or_else(|| visible_rows(projection).find(|r| r.selected))
        .or_else(|| visible_rows(projection).next())
}

/// Keep an unfinished note across re-renders, but never offer a draft for
/// another app simply because sorting/filtering changed the focused row.
#[derive(Clone)]
pub(super) struct NoteDraft {
    owner: Rc<std::cell::RefCell<Option<String>>>,
    input: Signal<String>,
}

impl NoteDraft {
    pub(super) fn new(input: Signal<String>) -> Self {
        Self {
            owner: Rc::default(),
            input,
        }
    }
    fn for_entry(&self, entry: &InstallEntry) -> Signal<String> {
        let id = wcleaner_core::install_entry_identity_hash(entry);
        let mut owner = self.owner.borrow_mut();
        if owner.as_ref() != Some(&id) {
            self.input.set(String::new());
            *owner = Some(id);
        }
        self.input.clone()
    }
}

#[derive(Clone)]
struct Programs {
    state: Signal<InventoryViewState>,
    status: Signal<String>,
    focused: Signal<Option<String>>,
    inspector_scroll: Signal<f32>,
    armed: Signal<Option<String>>,
    exec: Option<Rc<DesktopExec>>,
    language: Rc<str>,
}

impl Programs {
    fn program_icon(&self, item: &InventoryRow, large: bool) -> View {
        #[cfg(windows)]
        if let Some(exec) = self.exec.as_deref()
            && let Some(icons) = &exec.program_icons
            && crate::fixture::current().is_none()
        {
            let revision = exec.data.with_untracked(|data| data.revision);
            let raw = item
                .display_icon
                .as_deref()
                .filter(|raw| !raw.is_empty() && raw.len() <= 960);
            if raw.is_some() || wcleaner_windows::has_program_icon_fallback(&item.entry) {
                return icons.tile(revision, raw, &item.entry, large);
            }
        }
        monogram(&item.entry.display_name, large)
    }

    fn t<'a>(&self, en: &'a str, de: &'a str) -> &'a str {
        phrase(&self.language, en, de)
    }
    fn focus(&self, id: &str) {
        self.armed.set(None);
        self.inspector_scroll.set(0.);
        self.focused.set(Some(id.to_owned()));
    }
    fn change(
        &self,
        view: View,
        persist: bool,
        mutate: impl Fn(&mut InventoryViewState) + 'static,
    ) -> View {
        let state = self.state.clone();
        let status = self.status.clone();
        view.on_click(move || mutate_view_state(&state, &status, persist, |s| mutate(s)))
    }
    fn review(&self, entry: Option<&InstallEntry>, title: &str, view: View) -> View {
        let Some((entry, exec)) = entry.cloned().zip(self.exec.clone()) else {
            return view.disabled(true);
        };
        let ctx = self.clone();
        view.accessible_label(format!("{title}: {}", entry.display_name))
            .disabled(exec.running.get())
            .on_click(move || {
                if !is_current(&exec, &entry) {
                    return;
                }
                ctx.focus(&entry.stable_id);
                exec.open_review(entry.clone(), &ctx.armed);
            })
    }
}

// Refuse stale or ambiguous rows even if an event arrived in the frame
// between a background inventory refresh and a retained view being removed.
pub(super) fn is_current(exec: &DesktopExec, entry: &InstallEntry) -> bool {
    !exec.running.with_untracked(|value| *value)
        && !exec.review.is_open()
        && exec.data.with_untracked(|data| {
            data.inventory_error.is_none() && unique_snapshot(&data.entries, entry)
        })
}

// F2 and Ctrl+U must operate on the same visible identity as the inspector.
// Do not use persisted selections or a previously highlighted invisible row.
pub(super) fn current_detail(exec: &DesktopExec, query: &Signal<String>) -> Option<InstallEntry> {
    let search = query.with_untracked(|s| s.to_lowercase());
    let entry = exec.data.with_untracked(|data| {
        exec.inventory_view.with_untracked(|state| {
            let projection = with_projection_cache(|cache| {
                cache.project(
                    data.inventory_revision,
                    state,
                    &data.entries,
                    &data.entries_metadata,
                    &search,
                    now_epoch_seconds(),
                )
            });
            let focused = exec.focused_program.with_untracked(Clone::clone);
            detail_candidate(&projection, focused.as_deref()).map(|row| row.entry.clone())
        })
    });
    entry.filter(|entry| is_current(exec, entry))
}

pub(super) fn uninstall_shortcut(event: &zgx::input::InputEvent) -> bool {
    matches!(
        event,
        zgx::input::InputEvent::KeyDown {
            key: zgx::input::Key::Character(letter),
            modifiers, repeat: false
        } if modifiers.control && !modifiers.shift && !modifiers.alt && !modifiers.meta
            && letter.eq_ignore_ascii_case("u")
    )
}

fn vendor_key(entry: &InstallEntry) -> String {
    format!(
        "vendor:{}",
        wcleaner_core::install_entry_identity_hash(entry)
    )
}

fn has_vendor_command(entry: &InstallEntry) -> bool {
    entry
        .uninstall_command
        .as_deref()
        .is_some_and(|value| !value.trim().is_empty())
}

pub(super) fn uninstall_detail(
    exec: &Rc<DesktopExec>,
    query: &Signal<String>,
    armed: &Signal<Option<String>>,
    language: &str,
) {
    let Some(entry) = current_detail(exec, query)
        .filter(|entry| has_vendor_command(entry) && crate::fixture::current().is_none())
    else {
        armed.set(None);
        exec.status
            .set(tr(language, "programs.uninstall-no-target"));
        return;
    };
    let key = vendor_key(&entry);
    if armed.with_untracked(|current| current.as_ref() == Some(&key)) {
        execute_confirmed_vendor_uninstall(exec, &entry, armed, language);
    } else {
        // Never store a confirmation prompt as a persistent operation status.
        // Render it from the current arm so Cancel and navigation remove it.
        exec.status.set(String::new());
        armed.set(Some(key));
    }
}

// Click and keyboard confirmation share the very same authorization guard.
// Consume the arm before dispatch, retain the original roots for leftovers.
fn execute_confirmed_vendor_uninstall(
    exec: &Rc<DesktopExec>,
    entry: &InstallEntry,
    armed: &Signal<Option<String>>,
    language: &str,
) {
    let key = vendor_key(entry);
    let confirmed = armed.with_untracked(|current| current.as_ref() == Some(&key));
    armed.set(None);
    if !confirmed
        || crate::fixture::current().is_some()
        || !is_current(exec, entry)
        || !has_vendor_command(entry)
    {
        return;
    }
    let in_progress = wcleaner_core::resources::trf(
        language,
        "programs.running-vendor-uninstall",
        &[&entry.display_name],
    );
    let operation = entry.clone();
    let review_entry = entry.clone();
    let review_armed = armed.clone();
    spawn_desktop_operation(
        exec,
        in_progress,
        move || execute_vendor_uninstall_entry(&operation),
        move |exec| {
            exec.running.set(false);
            if !exec.review.is_open() {
                exec.open_review(review_entry, &review_armed);
            }
        },
    );
}

fn unique_snapshot(entries: &[InstallEntry], expected: &InstallEntry) -> bool {
    let mut current = entries.iter().filter(|e| e.stable_id == expected.stable_id);
    !expected.stable_id.trim().is_empty()
        && current.next() == Some(expected)
        && current.next().is_none()
}

pub(super) fn scope_label(scope: &wcleaner_core::AccountScope, lang: &str) -> &'static str {
    use wcleaner_core::AccountScope::*;
    match scope {
        CurrentUser => phrase(lang, "User", "Benutzer"),
        AllUsers => phrase(lang, "All users", "Alle Nutzer"),
        Machine => phrase(lang, "Machine", "Computer"),
    }
}

fn value_or_dash(value: String) -> String {
    if value.trim().is_empty() {
        "—".to_owned()
    } else {
        value
    }
}

fn date_label(value: &str) -> String {
    if value.len() == 8 && value.bytes().all(|b| b.is_ascii_digit()) {
        format!("{}-{}-{}", &value[..4], &value[4..6], &value[6..])
    } else {
        value.to_owned()
    }
}

// Loading and unavailable tiles: hash the display name, not the registry
// path, to keep each fallback consistent after sorting or filtering.
fn tile_colors(name: &str) -> (u32, u32) {
    let c = colors();
    if c.contrast() {
        return (c.primary, c.active);
    }
    const SWATCHES: [(u32, u32); 6] = [
        (0xf5ca7c, 0x3c3123),
        (0xff9488, 0x412726),
        (0xccd0dd, 0x30323a),
        (0xb1a1ff, 0x312d4d),
        (0x8dafff, 0x232f48),
        (0x81c3fa, 0x21334b),
    ];
    let key = name.split_whitespace().next().unwrap_or_default();
    let hash = key.bytes().fold(0x811c_9dc5u32, |hash, byte| {
        (hash ^ u32::from(byte.to_ascii_lowercase())).wrapping_mul(0x0100_0193)
    });
    let (light, dark) = SWATCHES[(hash >> 24) as usize % SWATCHES.len()];
    if c.canvas > 0xdddddd {
        (dark, light)
    } else {
        (light, dark)
    }
}

fn initials(name: &str) -> String {
    let mut words = name
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty());
    let Some(first) = words.next() else {
        return "?".into();
    };
    // Preserve acronyms such as OBS rather than appending a generic
    // suffix's initial ("Studio", "Desktop", etc.) to the first letter.
    if first.chars().count() > 1 && first.chars().all(|c| c.is_ascii_uppercase()) {
        return first.chars().take(2).collect();
    }
    first
        .chars()
        .take(1)
        .chain(
            words
                .next()
                .and_then(|s| s.chars().next())
                .or_else(|| first.chars().nth(1)),
        )
        .flat_map(char::to_uppercase)
        .take(2)
        .collect()
}

// A non-secret paint identity, never used to authorize an operation.
// Zero is reserved for a closed inspector or review dialog.
pub(super) fn motion_key(stable_id: &str) -> u64 {
    use std::hash::{DefaultHasher, Hash, Hasher};
    let mut hash = DefaultHasher::new();
    stable_id.hash(&mut hash);
    hash.finish().max(1)
}

fn monogram(name: &str, large: bool) -> View {
    let (ink, fill) = tile_colors(name);
    let size = if large { 46. } else { 38. };
    div()
        .size(size, size)
        .shrink_0()
        .rounded(if large { 12. } else { 10. })
        .bg(rgb(fill))
        .items_center()
        .justify_center()
        .pointer_events(false)
        .accessible_hidden()
        .child(
            text(initials(name))
                .text_color(rgb(ink))
                .font_weight(600)
                .text_size(if large { 18. } else { 14. }),
        )
}

fn field(label: &str, value: impl Into<String>) -> View {
    column()
        .w_full()
        .min_w(0.)
        .gap(space::TIGHT)
        .shrink_0()
        .child(caption(label).text_size(scaled_font(11.)).font_weight(600))
        .child(
            mono(value_or_dash(value.into()), 12., colors().secondary)
                .line_height(scaled_font(18.))
                .w_full()
                .text_wrap(true),
        )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn inventory_list_filtered(
    entries: Rc<Vec<InstallEntry>>,
    metadata: Rc<BTreeMap<String, InventoryEntryMetadata>>,
    inventory_revision: u64,
    inventory_error: Option<String>,
    merge_summary: InventoryMergeSummary,
    search: &str,
    offset: Signal<f32>,
    export_status: Signal<String>,
    view_state: Signal<InventoryViewState>,
    group_input: Signal<String>,
    comment_input: NoteDraft,
    exec: Option<Rc<DesktopExec>>,
    armed_uninstall: Signal<Option<String>>,
    language: &str,
    focused: Signal<Option<String>>,
    inspector_scroll: Signal<f32>,
) -> View {
    view_state.with_untracked(|state| {
        inventory_list_filtered_for_state(
            state,
            entries,
            metadata,
            inventory_revision,
            inventory_error,
            merge_summary,
            search,
            offset,
            export_status,
            view_state.clone(),
            group_input,
            comment_input,
            exec,
            armed_uninstall,
            language,
            focused,
            inspector_scroll,
        )
    })
}

#[allow(clippy::too_many_arguments)]
fn inventory_list_filtered_for_state(
    state: &InventoryViewState,
    entries: Rc<Vec<InstallEntry>>,
    metadata: Rc<BTreeMap<String, InventoryEntryMetadata>>,
    inventory_revision: u64,
    inventory_error: Option<String>,
    merge_summary: InventoryMergeSummary,
    search: &str,
    offset: Signal<f32>,
    export_status: Signal<String>,
    view_state: Signal<InventoryViewState>,
    group_input: Signal<String>,
    comment_input: NoteDraft,
    exec: Option<Rc<DesktopExec>>,
    armed_uninstall: Signal<Option<String>>,
    language: &str,
    focused: Signal<Option<String>>,
    inspector_scroll: Signal<f32>,
) -> View {
    let (projection, visual_rows) = with_projection_cache(|cache| {
        let projection = cache.project(
            inventory_revision,
            state,
            &entries,
            &metadata,
            search,
            now_epoch_seconds(),
        );
        let visual_rows = cache.visual_rows(&projection, state.view_mode);
        (projection, visual_rows)
    });

    let c = colors();
    let ctx = Programs {
        state: view_state,
        status: export_status,
        focused,
        inspector_scroll,
        armed: armed_uninstall,
        exec: exec.filter(|_| inventory_error.is_none()),
        language: language.into(),
    };
    let id = ctx.focused.get();
    let detail = detail_candidate(&projection, id.as_deref());
    let (total, measured) = visible_rows(&projection)
        .filter_map(|r| r.entry.size_bytes)
        .fold((0u64, 0usize), |(bytes, count), size| {
            (bytes.saturating_add(size), count + 1)
        });
    let empty = inventory_empty_state_message(
        inventory_error.as_deref(),
        projection.total_entries,
        projection.visible_entries,
        search,
        state,
    );
    let title = ctx.page_header(&projection, detail, state, total, measured);
    let toolbar = ctx.toolbar(state, group_input, merge_summary);
    let mut center = column()
        .min_w(0.)
        .min_h(0.)
        .grow()
        .flex_basis(0.)
        .container()
        .overflow_hidden()
        .gap(space::PANEL)
        .child(toolbar);
    if let Some(active) = detail
        && let Some(key) = ctx.armed.with_untracked(Clone::clone)
        && key == vendor_key(&active.entry)
        && ctx
            .exec
            .as_ref()
            .is_some_and(|exec| is_current(exec, &active.entry))
    {
        center = center.child(
            text(wcleaner_core::resources::trf(
                language,
                "programs.uninstall-armed",
                &[&active.entry.display_name],
            ))
            .w_full()
            .px(space::SECTION)
            .py(space::RELATED)
            .bg(rgb(c.danger_soft))
            .text_color(rgb(c.primary))
            .text_size(scaled_font(12.))
            .text_wrap(true),
        );
    }
    if let Some(message) = empty {
        center = center.child(
            column()
                .p(space::PAGE)
                .gap(space::GROUP)
                .child(icon("search", c.muted, 20.))
                .child(
                    text(message)
                        .text_color(rgb(c.secondary))
                        .text_size(scaled_font(13.))
                        .text_wrap(true),
                ),
        );
    } else {
        if let Some(err) = inventory_error {
            center = center.child(
                text(format!(
                    "{}: {err}",
                    ctx.t("Previous snapshot", "Vorherige Ansicht")
                ))
                .px(space::SECTION)
                .py(space::TIGHT)
                .text_color(rgb(c.caution))
                .text_size(scaled_font(12.))
                .text_wrap(true),
            );
        }
        center = center.child(ctx.table(&projection, detail, state, offset, visual_rows));
    }
    center = center.child(ctx.selection_actions(&projection, state, detail));
    let mut split = row()
        .w_full()
        .min_w(0.)
        .min_h(0.)
        .grow()
        .flex_basis(0.)
        .gap(space::PAGE)
        .when_container(narrow(), |s| s.flex_col().gap(space::PANEL))
        .overflow_hidden()
        .child(center);
    if let Some(selected) = detail {
        split =
            split.child(ctx.inspector(selected, total, comment_input.for_entry(&selected.entry)));
    } else {
        split = split.child(crate::motion::inspector(div().hidden(), 0));
    }
    if !ctx.exec.as_ref().is_some_and(|exec| exec.review.is_open()) {
        split = split.child(crate::motion::review(div().hidden(), 0));
    }
    let page = column()
        .w_full()
        .min_w(0.)
        .shrink_0()
        .child(title)
        .child(split);
    // The table and inspector each scroll independently. In a short window
    // or at very large text sizes, the workspace itself also needs to be
    // scrollable; otherwise a wrapped toolbar can collapse the list to zero.
    // Its bounded, measured viewport keeps 100k rows virtualized.
    component(move |cx| {
        let viewport = cx.state(None::<Signal<(f32, f32)>>);
        let on_mount = viewport.clone();
        let page = page.reactive_style(move || {
            let (width, height) = viewport
                .with(|signal| signal.as_ref().map(Signal::get))
                .unwrap_or((0., 0.));
            let (x, y, gap, min) = if width <= stack_width() {
                (space::GROUP, space::GROUP, space::GROUP, scaled_font(632.))
            } else if width <= 1052. {
                (
                    space::SECTION,
                    space::SECTION,
                    space::PANEL,
                    scaled_font(400.),
                )
            } else {
                (space::GUTTER, space::LARGE, space::PAGE, scaled_font(400.))
            };
            Styles::new().h(height.max(min)).px(x).py(y).gap(gap)
        });
        scroll(cx.state(0.))
            .id("programs-workspace")
            .w_full()
            .h_full()
            .min_w(0.)
            .min_h(0.)
            .container()
            .scrollbar(true)
            .scrollbar_style(crate::precision::rail())
            .on_mount(move |node| {
                on_mount.mutate(|slot| {
                    *slot = node.observe_size();
                    true
                });
            })
            .child(page)
    })
}

fn stack_width() -> f32 {
    scaled_font(748.).clamp(748., 1120.)
}

fn narrow() -> Query {
    Query::new().max_w(stack_width())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stale_blank_and_duplicate_records_are_never_live_targets() {
        let one = entry("one");
        let same = [one.clone(), one.clone()];
        assert!(!unique_snapshot(&[], &one));
        assert!(unique_snapshot(&same[..1], &one));
        assert!(!unique_snapshot(&same, &one));
        let blank = entry(" ");
        assert!(!unique_snapshot(std::slice::from_ref(&blank), &blank));
        let changed = InstallEntry {
            version: Some("2".to_owned()),
            ..one.clone()
        };
        assert!(!unique_snapshot(&[changed], &one));
    }

    pub(super) fn entry(id: &str) -> InstallEntry {
        InstallEntry {
            stable_id: id.to_owned(),
            display_name: id.to_owned(),
            version: None,
            publisher: None,
            install_location: None,
            uninstall_command: None,
            quiet_uninstall_command: None,
            registry_key: None,
            product_id: None,
            owner_sid: None,
            registry_view: None,
            account_scope: wcleaner_core::AccountScope::CurrentUser,
            kind: wcleaner_core::InstallKind::Exe,
            size_bytes: None,
            system_component: false,
            hidden: false,
        }
    }

    #[test]
    fn focus_outranks_selection_but_never_bypasses_a_filter() {
        let apps = [entry("one"), entry("two")];
        let mut state = initial_state(InventoryViewState::default());
        state.toggle_selected("one");
        let all = project_inventory(&state, &apps, &BTreeMap::new(), "", 0);
        let filtered = project_inventory(&state, &apps, &BTreeMap::new(), "one", 0);
        assert_eq!(
            detail_candidate(&all, Some("two")).unwrap().entry.stable_id,
            "two"
        );
        assert_eq!(
            detail_candidate(&filtered, Some("two"))
                .unwrap()
                .entry
                .stable_id,
            "one"
        );
        assert_eq!(detail_candidate(&all, None).unwrap().entry.stable_id, "one");
    }
    #[test]
    fn uninstall_keyboard_activation_requires_fresh_ctrl_u() {
        use zgx::input::{InputEvent, Key, Modifiers};
        let event = |letter: &str, control, shift, repeat| InputEvent::KeyDown {
            key: Key::Character(letter.to_owned()),
            modifiers: Modifiers {
                control,
                shift,
                ..Default::default()
            },
            repeat,
        };
        assert!(uninstall_shortcut(&event("u", true, false, false)));
        assert!(!uninstall_shortcut(&event("u", true, false, true)));
        assert!(!uninstall_shortcut(&event("u", false, false, false)));
        assert!(!uninstall_shortcut(&event("U", true, true, false)));
        assert!(!uninstall_shortcut(&event("i", true, false, false)));
    }

    #[test]
    fn uninstall_arm_cannot_cross_an_identity_change() {
        let one = entry("one");
        assert!(!has_vendor_command(&one));
        let valid = InstallEntry {
            uninstall_command: Some("fixture-only".to_owned()),
            ..one.clone()
        };
        assert!(has_vendor_command(&valid));
        assert_ne!(vendor_key(&one), vendor_key(&valid));
        assert_ne!(
            vendor_key(&valid),
            vendor_key(&InstallEntry {
                version: Some("2".to_owned()),
                ..valid.clone()
            })
        );
    }

    #[test]
    fn fresh_layout_preserves_saved_choices() {
        let fresh = initial_state(InventoryViewState::default());
        assert_eq!(fresh.sort_column, InventoryColumn::Size);
        assert_eq!(fresh.group_mode, InventoryGroupMode::None);
        let saved = InventoryViewState {
            include_hidden: true,
            ..Default::default()
        };
        assert_eq!(initial_state(saved.clone()), saved);
    }
    #[test]
    fn windows_dates_do_not_change_locale_strings() {
        assert_eq!(date_label("20261003"), "2026-10-03");
        assert_eq!(date_label("2026.10.03"), "2026.10.03");
        assert_eq!(date_label("äber01x"), "äber01x");
    }
    #[test]
    fn initials_are_bounded_and_unicode_safe() {
        assert_eq!(initials("Visual Studio Code"), "VS");
        assert_eq!(initials("7-Zip"), "7Z");
        assert_eq!(initials("OBS Studio"), "OB");
        assert_eq!(initials(""), "?");
        assert_eq!(initials("Ångström"), "ÅN");
    }

    #[test]
    fn view_switch_key_tracks_selection_but_not_bulk_first_seen_maps() {
        let base = InventoryViewState::default();
        let mut selection = base.clone();
        selection.toggle_selected("chosen");
        assert_ne!(view_state_key(&base), view_state_key(&selection));
        let mut first_seen = base.clone();
        first_seen.first_seen_epoch.insert("bulk".to_owned(), 123);
        assert_eq!(
            view_state_key(&base),
            view_state_key(&first_seen),
            "first-seen bulk maps change with the inventory snapshot revision"
        );
        let mut commented = base.clone();
        commented.set_comment("one", "note").unwrap();
        assert_ne!(view_state_key(&base), view_state_key(&commented));
    }
}
