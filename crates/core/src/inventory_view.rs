//! Inventory presentation state shared by the desktop shell and tests.
//!
//! This module is deliberately cosmetic. It contains no approval, cleanup
//! consent, uninstall credential, or executable instruction state. Selections
//! are runtime targeting state only and are never persisted across restarts.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::sync::{Arc, Condvar, Mutex};

use crate::InstallEntry;

pub const INVENTORY_VIEW_SCHEMA_VERSION: u32 = 1;
pub const NEW_INSTALL_WINDOW_SECONDS: u64 = 7 * 24 * 60 * 60;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum InventoryViewMode {
    #[default]
    Details,
    List,
    Icons,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum InventorySortDirection {
    #[default]
    Ascending,
    Descending,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum InventoryGroupMode {
    None,
    #[default]
    NewInstalls,
    Publisher,
    Type,
    AccountScope,
    Custom,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum InventoryColumn {
    #[default]
    Name,
    Size,
    Version,
    Type,
    InstallationDate,
    Company,
    Comment,
    UninstallString,
    RegistryKey,
    Website,
    AccountScope,
    ProductId,
}

impl InventoryColumn {
    pub const ALL: [Self; 12] = [
        Self::Name,
        Self::Size,
        Self::Version,
        Self::Type,
        Self::InstallationDate,
        Self::Company,
        Self::Comment,
        Self::UninstallString,
        Self::RegistryKey,
        Self::Website,
        Self::AccountScope,
        Self::ProductId,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Name => "Name",
            Self::Size => "Size",
            Self::Version => "Version",
            Self::Type => "Type",
            Self::InstallationDate => "Installation Date",
            Self::Company => "Company",
            Self::Comment => "Comment",
            Self::UninstallString => "Uninstall String",
            Self::RegistryKey => "Registry Key",
            Self::Website => "Website",
            Self::AccountScope => "Scope",
            Self::ProductId => "Product ID",
        }
    }

    fn canonical_order(self) -> usize {
        Self::ALL
            .iter()
            .position(|candidate| *candidate == self)
            .unwrap_or(usize::MAX)
    }
}

fn default_visible_columns() -> Vec<InventoryColumn> {
    vec![
        InventoryColumn::Name,
        InventoryColumn::Size,
        InventoryColumn::Version,
        InventoryColumn::Type,
        InventoryColumn::InstallationDate,
        InventoryColumn::Company,
        InventoryColumn::Comment,
    ]
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InventoryViewState {
    pub schema_version: u32,

    #[serde(default)]
    pub view_mode: InventoryViewMode,

    #[serde(default)]
    pub sort_column: InventoryColumn,

    #[serde(default)]
    pub sort_direction: InventorySortDirection,

    #[serde(default)]
    pub group_mode: InventoryGroupMode,

    #[serde(default = "default_visible_columns")]
    pub visible_columns: Vec<InventoryColumn>,

    #[serde(default)]
    pub include_hidden: bool,

    #[serde(default)]
    pub include_system: bool,

    #[serde(default)]
    pub new_only: bool,

    #[serde(default)]
    pub updates_only: bool,

    /// User-assigned cosmetic groups keyed by stable install identity.
    #[serde(default)]
    pub custom_groups: BTreeMap<String, String>,

    /// User comments keyed by stable install identity. These are display data
    /// only and are never interpreted as commands or ownership evidence.
    #[serde(default)]
    pub comments: BTreeMap<String, String>,

    /// First observation for installs that appeared after the baseline. A zero
    /// value means part of the initial baseline rather than a new install.
    #[serde(default)]
    pub first_seen_epoch: BTreeMap<String, u64>,

    /// IDs present in the last successfully observed inventory. Persisting this
    /// snapshot lets a restart distinguish a reappearing install from a row
    /// that merely survived an incremental refresh.
    #[serde(default)]
    pub present_ids: BTreeSet<String>,

    #[serde(default)]
    pub baseline_seeded: bool,

    /// Runtime row targeting state. It survives in-process refreshes by stable
    /// identity, but is never written to disk: a saved view cannot become a
    /// stored selection or any form of deferred destructive consent.
    #[serde(skip)]
    pub selected_ids: BTreeSet<String>,
}

impl Default for InventoryViewState {
    fn default() -> Self {
        Self {
            schema_version: INVENTORY_VIEW_SCHEMA_VERSION,
            view_mode: InventoryViewMode::Details,
            sort_column: InventoryColumn::Name,
            sort_direction: InventorySortDirection::Ascending,
            group_mode: InventoryGroupMode::NewInstalls,
            visible_columns: default_visible_columns(),
            include_hidden: false,
            include_system: false,
            new_only: false,
            updates_only: false,
            custom_groups: BTreeMap::new(),
            comments: BTreeMap::new(),
            first_seen_epoch: BTreeMap::new(),
            present_ids: BTreeSet::new(),
            baseline_seeded: false,
            selected_ids: BTreeSet::new(),
        }
    }
}

fn valid_stable_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && !value.chars().any(|character| character.is_control())
}

fn validate_group_name(value: &str) -> Result<(), String> {
    if value.is_empty() || value.len() > 64 || value.chars().any(|c| c.is_control()) {
        return Err("group names must be 1..=64 characters without control characters".into());
    }
    Ok(())
}

fn validate_comment(value: &str) -> Result<(), String> {
    if value.len() > 1024 || value.chars().any(|c| c.is_control()) {
        return Err("comments must be <=1024 characters without control characters".into());
    }
    Ok(())
}

impl InventoryViewState {
    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != INVENTORY_VIEW_SCHEMA_VERSION {
            return Err(format!(
                "unsupported inventory view schema version {}",
                self.schema_version
            ));
        }
        if self.visible_columns.is_empty() || !self.visible_columns.contains(&InventoryColumn::Name)
        {
            return Err("visible columns must include Name".into());
        }
        let mut columns = BTreeSet::new();
        for column in &self.visible_columns {
            if !columns.insert(*column) {
                return Err(format!("duplicate inventory column {}", column.label()));
            }
        }
        for stable_id in self
            .custom_groups
            .keys()
            .chain(self.comments.keys())
            .chain(self.first_seen_epoch.keys())
            .chain(self.present_ids.iter())
            .chain(self.selected_ids.iter())
        {
            if !valid_stable_id(stable_id) {
                return Err("inventory view state contains an invalid stable install id".into());
            }
        }
        for group in self.custom_groups.values() {
            validate_group_name(group)?;
        }
        for comment in self.comments.values() {
            validate_comment(comment)?;
        }
        Ok(())
    }

    /// Show or hide a details column. Name is the row identity column and is
    /// always visible; columns are restored in canonical manual order rather
    /// than insertion order.
    pub fn toggle_column(&mut self, column: InventoryColumn) -> bool {
        if column == InventoryColumn::Name {
            return false;
        }
        if let Some(position) = self
            .visible_columns
            .iter()
            .position(|visible| *visible == column)
        {
            self.visible_columns.remove(position);
        } else {
            self.visible_columns.push(column);
        }
        self.visible_columns
            .sort_by_key(|column| column.canonical_order());
        true
    }

    pub fn toggle_selected(&mut self, stable_id: &str) -> bool {
        if !self.selected_ids.remove(stable_id) {
            self.selected_ids.insert(stable_id.to_string());
        }
        true
    }

    pub fn clear_selection(&mut self) -> bool {
        let had_selection = !self.selected_ids.is_empty();
        self.selected_ids.clear();
        had_selection
    }

    pub fn select_ids(&mut self, stable_ids: impl IntoIterator<Item = String>) -> usize {
        let before = self.selected_ids.len();
        self.selected_ids.extend(stable_ids);
        self.selected_ids.len() - before
    }

    pub fn assign_group(
        &mut self,
        stable_ids: &[String],
        group_name: &str,
    ) -> Result<usize, String> {
        let group_name = group_name.trim();
        validate_group_name(group_name)?;
        if stable_ids
            .iter()
            .any(|stable_id| !valid_stable_id(stable_id))
        {
            return Err("cannot assign a group to an invalid stable install id".into());
        }
        let mut changed = 0;
        for stable_id in stable_ids {
            if self.custom_groups.get(stable_id) != Some(&group_name.to_string()) {
                self.custom_groups
                    .insert(stable_id.clone(), group_name.to_string());
                changed += 1;
            }
        }
        Ok(changed)
    }

    pub fn ungroup(&mut self, stable_ids: &[String]) -> usize {
        stable_ids
            .iter()
            .filter(|stable_id| self.custom_groups.remove(*stable_id).is_some())
            .count()
    }

    pub fn set_comment(&mut self, stable_id: &str, comment: &str) -> Result<bool, String> {
        if !valid_stable_id(stable_id) {
            return Err("cannot assign a comment to an invalid stable install id".into());
        }
        let comment = comment.trim();
        validate_comment(comment)?;
        let had_comment = self.comments.contains_key(stable_id);
        if comment.is_empty() {
            self.comments.remove(stable_id);
            return Ok(had_comment);
        }
        if self.comments.get(stable_id) == Some(&comment.to_string()) {
            return Ok(false);
        }
        self.comments
            .insert(stable_id.to_string(), comment.to_string());
        Ok(true)
    }

    /// Observe one complete successful inventory snapshot. The first snapshot
    /// is a baseline and does not make every machine-wide install look new.
    /// Later appearances are new because they were absent from the previous
    /// successfully observed snapshot. Selections for rows that survived the
    /// refresh keep their stable identity; selections for rows that are truly
    /// absent from a successful snapshot are dropped rather than resurfacing
    /// as stale targeting state if the same identity reappears later.
    pub fn observe_inventory(
        &mut self,
        entries: &[InstallEntry],
        now_epoch_seconds: u64,
    ) -> InventoryObservation {
        let current_ids = entries
            .iter()
            .map(|entry| entry.stable_id.clone())
            .collect::<BTreeSet<_>>();
        let missing = self.present_ids.difference(&current_ids).count();
        let mut newly_seen = 0;
        let mut baseline_entries = 0;
        if self.baseline_seeded {
            for stable_id in current_ids.difference(&self.present_ids) {
                self.first_seen_epoch
                    .insert(stable_id.clone(), now_epoch_seconds);
                newly_seen += 1;
            }
        } else {
            for stable_id in &current_ids {
                self.first_seen_epoch.entry(stable_id.clone()).or_insert(0);
                baseline_entries += 1;
            }
            self.baseline_seeded = true;
        }
        let selected_before = self.selected_ids.len();
        self.selected_ids
            .retain(|stable_id| current_ids.contains(stable_id));
        let deselected = selected_before - self.selected_ids.len();
        // Entries that are gone can never render as "new" again once their
        // observation window has expired; drop them so the persisted map stays
        // bounded across uninstall/reinstall churn.
        self.first_seen_epoch.retain(|stable_id, first_seen| {
            current_ids.contains(stable_id)
                || (*first_seen != 0
                    && (*first_seen > now_epoch_seconds
                        || now_epoch_seconds - *first_seen <= NEW_INSTALL_WINDOW_SECONDS))
        });
        self.present_ids = current_ids;
        InventoryObservation {
            baseline_entries,
            newly_seen,
            missing,
            deselected,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct InventoryObservation {
    pub baseline_entries: usize,
    pub newly_seen: usize,
    pub missing: usize,
    pub deselected: usize,
}

/// Read-only metadata that is useful for presentation but is not part of the
/// stable inventory identity. The desktop fills this from the existing
/// details adapter in its background inventory pass.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct InventoryEntryMetadata {
    pub display_icon: Option<String>,
    pub install_date: Option<String>,
    pub website: Option<String>,
    pub update_link: Option<String>,
    pub help_link: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InventoryRow {
    pub entry: Arc<InstallEntry>,
    pub install_date: Option<String>,
    pub website: Option<String>,
    pub update_link: Option<String>,
    pub help_link: Option<String>,
    pub display_icon: Option<String>,
    pub comment: String,
    pub is_update: bool,
    pub is_new: bool,
    pub selected: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum InventoryListRow {
    GroupHeader { name: String, count: usize },
    Entry(Box<InventoryRow>),
}

#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub enum InventoryRowKey {
    Group(String),
    Entry(String),
    EntrySet(Vec<String>),
}

impl InventoryListRow {
    pub fn key(&self) -> InventoryRowKey {
        match self {
            Self::GroupHeader { name, .. } => InventoryRowKey::Group(name.clone()),
            Self::Entry(row) => InventoryRowKey::Entry(row.entry.stable_id.clone()),
        }
    }
}

pub const INVENTORY_ICON_VIEW_COLUMNS: usize = 3;

/// Rows after applying the cosmetic view-mode transform. Details and List use
/// one inventory row per visual row; Icons packs a bounded number of cards into
/// one virtualized row so large inventories do not disable virtualization.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum InventoryVisualRow {
    GroupHeader { name: String, count: usize },
    Entry(usize),
    IconSet(Vec<usize>),
}

/// Project list rows into visual rows without dropping or reordering entries.
/// Group boundaries flush icon card batches so a card row never spans groups.
/// Entries reference indices into `projection.rows` so rendering does not
/// deep-copy the inventory a second time.
pub fn visual_inventory_rows(
    projection: &InventoryProjection,
    mode: InventoryViewMode,
) -> Vec<InventoryVisualRow> {
    visual_inventory_rows_in(projection, mode, INVENTORY_ICON_VIEW_COLUMNS)
}

/// [`visual_inventory_rows`] with as many cards in a row as the view has room
/// for.
pub fn visual_inventory_rows_in(
    projection: &InventoryProjection,
    mode: InventoryViewMode,
    columns: usize,
) -> Vec<InventoryVisualRow> {
    let columns = columns.max(1);
    fn flush_icons(visual: &mut Vec<InventoryVisualRow>, pending: &mut Vec<usize>) {
        if !pending.is_empty() {
            visual.push(InventoryVisualRow::IconSet(std::mem::take(pending)));
        }
    }

    let mut visual = Vec::new();
    let mut pending_icons = Vec::<usize>::new();
    for (index, row) in projection.rows.iter().enumerate() {
        match row {
            InventoryListRow::GroupHeader { name, count } => {
                flush_icons(&mut visual, &mut pending_icons);
                visual.push(InventoryVisualRow::GroupHeader {
                    name: name.clone(),
                    count: *count,
                });
            }
            InventoryListRow::Entry(_) if mode == InventoryViewMode::Icons => {
                pending_icons.push(index);
                if pending_icons.len() >= columns {
                    flush_icons(&mut visual, &mut pending_icons);
                }
            }
            InventoryListRow::Entry(_) => {
                visual.push(InventoryVisualRow::Entry(index));
            }
        }
    }
    flush_icons(&mut visual, &mut pending_icons);
    visual
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InventoryProjection {
    pub rows: Vec<InventoryListRow>,
    pub visible_entries: usize,
    pub total_entries: usize,
    pub hidden_excluded: usize,
    pub system_excluded: usize,
    pub filters_active: bool,
}

/// Conservative display classification for operating-system update entries.
/// Windows does not expose a reliable update bit in the current shared
/// inventory model; this deliberately recognizes only explicit KB/update
/// registration shapes instead of treating every publisher link or updater
/// product as an operating-system update.
fn starts_with_ascii_ci(text: &str, prefix: &str) -> bool {
    text.as_bytes()
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
}

fn contains_case_insensitive(haystack: &str, needle_lower: &str) -> bool {
    if needle_lower.is_empty() {
        return true;
    }
    if haystack.is_ascii() && needle_lower.is_ascii() {
        let haystack = haystack.as_bytes();
        let needle = needle_lower.as_bytes();
        return haystack.len() >= needle.len()
            && haystack
                .windows(needle.len())
                .any(|window| window.eq_ignore_ascii_case(needle));
    }
    haystack.to_lowercase().contains(needle_lower)
}

pub fn is_probable_update_entry(entry: &InstallEntry) -> bool {
    let name = entry.display_name.as_str();
    let leaf = entry
        .registry_key
        .as_deref()
        .unwrap_or_default()
        .rsplit('\\')
        .next()
        .unwrap_or_default();
    let kb_shape = |value: &str| {
        let bytes = value.as_bytes();
        bytes.len() >= 5
            && bytes[0].eq_ignore_ascii_case(&b'k')
            && bytes[1].eq_ignore_ascii_case(&b'b')
            && bytes[2..]
                .iter()
                .take_while(|byte| byte.is_ascii_digit())
                .count()
                >= 3
    };
    kb_shape(leaf)
        || kb_shape(
            name.split_whitespace()
                .next()
                .unwrap_or_default()
                .trim_end_matches(':'),
        )
        || starts_with_ascii_ci(name, "security update for")
        || starts_with_ascii_ci(name, "cumulative update for")
        || starts_with_ascii_ci(name, "update for microsoft windows")
        || starts_with_ascii_ci(name, "hotfix for")
}

fn valid_date_parts(year: i64, month: u32, day: u32) -> bool {
    if !(1900..=2100).contains(&year) || !(1..=12).contains(&month) || day == 0 {
        return false;
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    day <= days
}

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let adjusted_year = if month <= 2 { year - 1 } else { year };
    let era = if adjusted_year >= 0 {
        adjusted_year
    } else {
        adjusted_year - 399
    } / 400;
    let year_of_era = adjusted_year - era * 400;
    let shifted_month = (month as i64 + 9) % 12;
    let day_of_year = (153 * shifted_month + 2) / 5 + day as i64 - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

fn parse_install_date_epoch(value: &str) -> Option<u64> {
    let compact = value
        .chars()
        .filter(|character| character.is_ascii_digit())
        .collect::<String>();
    if compact.len() != 8 {
        return None;
    }
    let year = compact[0..4].parse::<i64>().ok()?;
    let month = compact[4..6].parse::<u32>().ok()?;
    let day = compact[6..8].parse::<u32>().ok()?;
    if !valid_date_parts(year, month, day) {
        return None;
    }
    let days = days_from_civil(year, month, day);
    u64::try_from(days.saturating_mul(86_400)).ok()
}

fn install_date_is_recent(
    install_date: Option<&str>,
    now_epoch_seconds: u64,
    window_seconds: u64,
) -> bool {
    let Some(install_date) = install_date.and_then(parse_install_date_epoch) else {
        return false;
    };
    install_date <= now_epoch_seconds && now_epoch_seconds - install_date <= window_seconds
}

fn is_new_install(
    state: &InventoryViewState,
    stable_id: &str,
    install_date: Option<&str>,
    now_epoch_seconds: u64,
) -> bool {
    install_date_is_recent(install_date, now_epoch_seconds, NEW_INSTALL_WINDOW_SECONDS)
        || state
            .first_seen_epoch
            .get(stable_id)
            .is_some_and(|first_seen| {
                *first_seen != 0
                    && *first_seen <= now_epoch_seconds
                    && now_epoch_seconds - *first_seen <= NEW_INSTALL_WINDOW_SECONDS
            })
}

fn normalized_install_date(value: Option<&str>) -> Option<String> {
    let compact = value?
        .chars()
        .filter(|character| character.is_ascii_digit())
        .collect::<String>();
    (compact.len() == 8).then_some(compact)
}

/// Precomputed comparison key for one row. Building it once per row avoids
/// allocating lowercase strings and Debug formatting on every comparison in
/// the O(n log n) sort.
#[derive(Eq, PartialEq, Ord, PartialOrd)]
struct InventorySortKey {
    primary_missing: bool,
    primary_text: String,
    primary_size: u64,
    display_name_lower: String,
    stable_id: String,
}

fn inventory_sort_key(column: InventoryColumn, row: &InventoryRow) -> InventorySortKey {
    let (primary_missing, primary_text, primary_size) = match column {
        InventoryColumn::Name => (false, row.entry.display_name.to_lowercase(), 0),
        InventoryColumn::Size => (
            row.entry.size_bytes.is_none(),
            String::new(),
            row.entry.size_bytes.unwrap_or(0),
        ),
        InventoryColumn::Version => (
            row.entry.version.is_none(),
            row.entry
                .version
                .as_deref()
                .unwrap_or_default()
                .to_lowercase(),
            0,
        ),
        InventoryColumn::Type => (false, format!("{:?}", row.entry.kind), 0),
        InventoryColumn::InstallationDate => {
            let compact = normalized_install_date(row.install_date.as_deref());
            (
                compact.is_none(),
                compact.unwrap_or_default().to_lowercase(),
                0,
            )
        }
        InventoryColumn::Company => (
            row.entry.publisher.is_none(),
            row.entry
                .publisher
                .as_deref()
                .unwrap_or_default()
                .to_lowercase(),
            0,
        ),
        InventoryColumn::Comment => (false, row.comment.to_lowercase(), 0),
        InventoryColumn::UninstallString => (
            row.entry.uninstall_command.is_none(),
            row.entry
                .uninstall_command
                .as_deref()
                .unwrap_or_default()
                .to_lowercase(),
            0,
        ),
        InventoryColumn::RegistryKey => (
            row.entry.registry_key.is_none(),
            row.entry
                .registry_key
                .as_deref()
                .unwrap_or_default()
                .to_lowercase(),
            0,
        ),
        InventoryColumn::Website => (
            row.website.is_none(),
            row.website.as_deref().unwrap_or_default().to_lowercase(),
            0,
        ),
        InventoryColumn::AccountScope => (false, format!("{:?}", row.entry.account_scope), 0),
        InventoryColumn::ProductId => (
            row.entry.product_id.is_none(),
            row.entry
                .product_id
                .as_deref()
                .unwrap_or_default()
                .to_lowercase(),
            0,
        ),
    };
    InventorySortKey {
        primary_missing,
        primary_text,
        primary_size,
        display_name_lower: row.entry.display_name.to_lowercase(),
        stable_id: row.entry.stable_id.clone(),
    }
}

fn group_name_for(row: &InventoryRow, mode: InventoryGroupMode) -> Option<String> {
    match mode {
        InventoryGroupMode::None => None,
        InventoryGroupMode::NewInstalls => Some(
            if row.is_new {
                "New Programs"
            } else {
                "Other Programs"
            }
            .to_string(),
        ),
        InventoryGroupMode::Publisher => Some(
            row.entry
                .publisher
                .clone()
                .filter(|publisher| !publisher.is_empty())
                .unwrap_or_else(|| "Unknown Publisher".into()),
        ),
        InventoryGroupMode::Type => Some(format!("{:?}", row.entry.kind)),
        InventoryGroupMode::AccountScope => Some(format!("{:?}", row.entry.account_scope)),
        InventoryGroupMode::Custom => Some("Ungrouped".to_string()),
    }
}

fn group_order_key(name: &str) -> (u8, String) {
    match name {
        "New Programs" => (0, String::new()),
        "Other Programs" | "Ungrouped" | "Unknown Publisher" => (9, name.to_lowercase()),
        _ => (1, name.to_lowercase()),
    }
}

#[derive(Clone, Copy)]
enum InventoryEntrySource<'a> {
    Borrowed(&'a InstallEntry),
    Shared(&'a Arc<InstallEntry>),
}

impl<'a> InventoryEntrySource<'a> {
    fn get(self) -> &'a InstallEntry {
        match self {
            Self::Borrowed(entry) => entry,
            Self::Shared(entry) => entry,
        }
    }

    fn into_shared(self) -> Arc<InstallEntry> {
        match self {
            Self::Borrowed(entry) => Arc::new(entry.clone()),
            Self::Shared(entry) => Arc::clone(entry),
        }
    }
}

/// Project the complete inventory through the saved view state. All filters
/// compose conjunctively: visibility flags, update/new filters, and search must
/// all match before a row is displayed.
pub fn project_inventory(
    state: &InventoryViewState,
    entries: &[InstallEntry],
    metadata: &BTreeMap<String, InventoryEntryMetadata>,
    search: &str,
    now_epoch_seconds: u64,
) -> InventoryProjection {
    project_inventory_impl(
        state,
        entries.len(),
        entries.iter().map(InventoryEntrySource::Borrowed),
        metadata,
        search,
        now_epoch_seconds,
    )
}

/// Like [`project_inventory`], but reuses shared entries from an immutable
/// snapshot instead of deep-copying every visible installation per render.
pub fn project_inventory_shared(
    state: &InventoryViewState,
    entries: &[Arc<InstallEntry>],
    metadata: &BTreeMap<String, InventoryEntryMetadata>,
    search: &str,
    now_epoch_seconds: u64,
) -> InventoryProjection {
    project_inventory_impl(
        state,
        entries.len(),
        entries.iter().map(InventoryEntrySource::Shared),
        metadata,
        search,
        now_epoch_seconds,
    )
}

fn project_inventory_impl<'a>(
    state: &InventoryViewState,
    total_entries: usize,
    entries: impl Iterator<Item = InventoryEntrySource<'a>>,
    metadata: &BTreeMap<String, InventoryEntryMetadata>,
    search: &str,
    now_epoch_seconds: u64,
) -> InventoryProjection {
    let query = search.trim().to_lowercase();
    let mut rows = Vec::new();
    let mut hidden_excluded = 0;
    let mut system_excluded = 0;
    for source in entries {
        let entry = source.get();
        if !state.include_hidden && entry.hidden {
            hidden_excluded += 1;
            continue;
        }
        if !state.include_system && entry.system_component {
            system_excluded += 1;
            continue;
        }
        let entry_metadata = metadata.get(&entry.stable_id);
        let install_date = entry_metadata.and_then(|metadata| metadata.install_date.clone());
        let website = entry_metadata.and_then(|metadata| metadata.website.clone());
        let update_link = entry_metadata.and_then(|metadata| metadata.update_link.clone());
        let help_link = entry_metadata.and_then(|metadata| metadata.help_link.clone());
        let display_icon = entry_metadata.and_then(|metadata| metadata.display_icon.clone());
        let comment = state
            .comments
            .get(&entry.stable_id)
            .cloned()
            .unwrap_or_default();
        let is_update = is_probable_update_entry(entry);
        if state.updates_only && !is_update {
            continue;
        }
        let is_new = is_new_install(
            state,
            &entry.stable_id,
            install_date.as_deref(),
            now_epoch_seconds,
        );
        if state.new_only && !is_new {
            continue;
        }
        if !query.is_empty()
            && !contains_case_insensitive(&entry.display_name, &query)
            && !contains_case_insensitive(entry.publisher.as_deref().unwrap_or_default(), &query)
            && !contains_case_insensitive(&comment, &query)
        {
            continue;
        }
        rows.push(InventoryRow {
            entry: source.into_shared(),
            install_date,
            website,
            update_link,
            help_link,
            display_icon,
            comment,
            is_update,
            is_new,
            selected: state.selected_ids.contains(&entry.stable_id),
        });
    }
    match state.sort_direction {
        InventorySortDirection::Ascending => {
            rows.sort_by_cached_key(|row| inventory_sort_key(state.sort_column, row));
        }
        InventorySortDirection::Descending => {
            rows.sort_by_cached_key(|row| {
                std::cmp::Reverse(inventory_sort_key(state.sort_column, row))
            });
        }
    }
    let visible_entries = rows.len();
    let list_rows = if state.group_mode == InventoryGroupMode::None {
        rows.into_iter()
            .map(|row| InventoryListRow::Entry(Box::new(row)))
            .collect()
    } else {
        let mut groups = BTreeMap::<String, Vec<InventoryRow>>::new();
        for row in rows {
            let custom_group = state.custom_groups.get(&row.entry.stable_id).cloned();
            let group = if state.group_mode == InventoryGroupMode::Custom {
                custom_group.unwrap_or_else(|| "Ungrouped".into())
            } else {
                group_name_for(&row, state.group_mode).unwrap_or_else(|| "Ungrouped".into())
            };
            groups.entry(group).or_default().push(row);
        }
        let mut ordered_groups = groups.into_iter().collect::<Vec<_>>();
        ordered_groups.sort_by_key(|(name, _)| group_order_key(name));
        let mut list_rows = Vec::new();
        for (name, rows) in ordered_groups {
            list_rows.push(InventoryListRow::GroupHeader {
                count: rows.len(),
                name,
            });
            list_rows.extend(
                rows.into_iter()
                    .map(|row| InventoryListRow::Entry(Box::new(row))),
            );
        }
        list_rows
    };
    InventoryProjection {
        rows: list_rows,
        visible_entries,
        total_entries,
        hidden_excluded,
        system_excluded,
        filters_active: state.new_only
            || state.updates_only
            || !state.include_hidden
            || !state.include_system,
    }
}

/// Explicit, actionable empty-state copy for the shell. Returning structured
/// text here keeps an empty virtual list from becoming a blank unexplained page.
pub fn inventory_empty_state_message(
    inventory_error: Option<&str>,
    total_entries: usize,
    visible_entries: usize,
    search: &str,
    state: &InventoryViewState,
) -> Option<String> {
    if let Some(error) = inventory_error
        && (total_entries == 0 || visible_entries == 0)
    {
        return Some(format!(
            "Inventory unavailable: {error}. The list is read-only; use Refresh to retry discovery."
        ));
    }
    if total_entries == 0 {
        return Some(
            "No installed programs were discovered. Use Refresh after installing software; discovery errors are shown instead of being treated as an empty machine."
                .into(),
        );
    }
    if visible_entries == 0 {
        let search = search.trim();
        let subject = if search.is_empty() {
            "No programs to show here.".to_owned()
        } else {
            format!("No programs match \u{201c}{search}\u{201d}.")
        };
        let mut filters = Vec::new();
        if state.new_only {
            filters.push("New");
        }
        if state.updates_only {
            filters.push("Updates");
        }
        let mut advice = Vec::new();
        if !filters.is_empty() {
            advice.push(format!("Only {} is shown.", filters.join(" and ")));
        }
        if !state.include_hidden || !state.include_system {
            advice.push("Hidden or system programs are left out.".to_owned());
        }
        return Some(
            std::iter::once(subject)
                .chain(advice)
                .collect::<Vec<_>>()
                .join(" "),
        );
    }
    None
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct InventoryMergeSummary {
    pub added: usize,
    pub removed: usize,
    pub changed: usize,
    pub unchanged: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InventoryMerge {
    pub entries: Vec<InstallEntry>,
    pub summary: InventoryMergeSummary,
}

/// Merge a refreshed inventory into the previous snapshot without changing
/// stable identities. Unchanged entries reuse the previous record, changed
/// entries replace only their own row, and additions/removals are counted
/// separately so the UI can report an incremental refresh honestly.
pub fn merge_inventory_shared(
    previous: &[Arc<InstallEntry>],
    refreshed: Vec<InstallEntry>,
) -> (Vec<Arc<InstallEntry>>, InventoryMergeSummary) {
    let previous_by_id = previous
        .iter()
        .map(|entry| (entry.stable_id.as_str(), entry))
        .collect::<std::collections::HashMap<_, _>>();
    let mut seen = BTreeSet::new();
    let mut summary = InventoryMergeSummary::default();
    let mut entries = Vec::with_capacity(refreshed.len());
    for entry in refreshed {
        seen.insert(entry.stable_id.clone());
        if let Some(previous_entry) = previous_by_id.get(entry.stable_id.as_str()) {
            if ***previous_entry == entry {
                entries.push(Arc::clone(previous_entry));
                summary.unchanged += 1;
            } else {
                entries.push(Arc::new(entry));
                summary.changed += 1;
            }
        } else {
            entries.push(Arc::new(entry));
            summary.added += 1;
        }
    }
    summary.removed = previous
        .iter()
        .filter(|entry| !seen.contains(&entry.stable_id))
        .count();
    (entries, summary)
}

pub fn merge_inventory_entries(
    previous: &[InstallEntry],
    refreshed: Vec<InstallEntry>,
) -> InventoryMerge {
    let previous_by_id = previous
        .iter()
        .map(|entry| (entry.stable_id.as_str(), entry))
        .collect::<std::collections::HashMap<_, _>>();
    let mut seen = BTreeSet::new();
    let mut summary = InventoryMergeSummary::default();
    let mut entries = Vec::with_capacity(refreshed.len());
    for entry in refreshed {
        seen.insert(entry.stable_id.clone());
        if let Some(previous_entry) = previous_by_id.get(entry.stable_id.as_str()) {
            if *previous_entry == &entry {
                entries.push((*previous_entry).clone());
                summary.unchanged += 1;
            } else {
                entries.push(entry);
                summary.changed += 1;
            }
        } else {
            entries.push(entry);
            summary.added += 1;
        }
    }
    summary.removed = previous
        .iter()
        .filter(|entry| !seen.contains(&entry.stable_id))
        .count();
    InventoryMerge { entries, summary }
}

pub fn parse_inventory_view_state(document: &str) -> Result<InventoryViewState, String> {
    let state: InventoryViewState = serde_json::from_str(document)
        .map_err(|error| format!("invalid inventory view JSON: {error}"))?;
    state.validate()?;
    Ok(state)
}

pub fn serialize_inventory_view_state(state: &InventoryViewState) -> Result<String, String> {
    state.validate()?;
    serde_json::to_string_pretty(state).map_err(|error| error.to_string())
}

pub fn inventory_view_state_path() -> Option<PathBuf> {
    std::env::var_os("LOCALAPPDATA").map(|base| {
        Path::new(&base)
            .join("WCleaner")
            .join("inventory-view.json")
    })
}

pub fn load_inventory_view_state_from(path: &Path) -> Result<InventoryViewState, String> {
    let document = std::fs::read_to_string(path).map_err(|error| error.to_string())?;
    parse_inventory_view_state(&document)
}

/// Load the cosmetic saved view. A missing or corrupt file falls back to the
/// default view rather than guessing partial state; direct-load APIs return
/// the error to tests and diagnostics.
pub fn load_inventory_view_state() -> InventoryViewState {
    inventory_view_state_path()
        .and_then(|path| load_inventory_view_state_from(&path).ok())
        .unwrap_or_default()
}

pub fn save_inventory_view_state_to(path: &Path, state: &InventoryViewState) -> Result<(), String> {
    let document = serialize_inventory_view_state(state)?;
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        std::fs::create_dir_all(parent).map_err(|error| error.to_string())?;
    }
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or("inventory view path has no file name")?;
    static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);
    let temp_path = parent.join(format!(
        ".{file_name}.{}.{}.tmp",
        std::process::id(),
        TEMP_COUNTER.fetch_add(1, AtomicOrdering::Relaxed)
    ));
    let result = (|| -> Result<(), String> {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp_path)
            .map_err(|error| error.to_string())?;
        file.write_all(document.as_bytes())
            .map_err(|error| error.to_string())?;
        file.sync_all().map_err(|error| error.to_string())?;
        drop(file);
        std::fs::rename(&temp_path, path).map_err(|error| error.to_string())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temp_path);
    }
    result
}

pub fn save_inventory_view_state(state: &InventoryViewState) -> Result<(), String> {
    let path = inventory_view_state_path().ok_or("LOCALAPPDATA is unavailable")?;
    save_inventory_view_state_to(&path, state)
}

struct ViewStateWriterShared {
    state: Mutex<ViewStateWriterState>,
    ready: Condvar,
}

struct ViewStateWriterState {
    pending: Option<InventoryViewState>,
    writing: bool,
    closed: bool,
}

/// One coalescing background writer for cosmetic view-state saves. Submitting
/// while a write is in flight replaces any queued state with the newest one;
/// every file replacement is atomic, and the shell is told about errors.
pub struct InventoryViewStateWriter {
    shared: Arc<ViewStateWriterShared>,
    thread: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl InventoryViewStateWriter {
    /// `failed` is called on the writer's thread.
    pub fn spawn(path: PathBuf, failed: impl Fn(String) + Send + 'static) -> Result<Self, String> {
        let shared = Arc::new(ViewStateWriterShared {
            state: Mutex::new(ViewStateWriterState {
                pending: None,
                writing: false,
                closed: false,
            }),
            ready: Condvar::new(),
        });
        let worker_shared = Arc::clone(&shared);
        let thread = std::thread::Builder::new()
            .name("wcleaner-view-prefs".into())
            .spawn(move || {
                let mut guard = worker_shared.state.lock().unwrap();
                loop {
                    while guard.pending.is_none() && !guard.closed {
                        guard = worker_shared.ready.wait(guard).unwrap();
                    }
                    if guard.closed && guard.pending.is_none() {
                        return;
                    }
                    let Some(next) = guard.pending.take() else {
                        continue;
                    };
                    guard.writing = true;
                    drop(guard);
                    let outcome = save_inventory_view_state_to(&path, &next);
                    if let Err(error) = outcome {
                        failed(error);
                    }
                    guard = worker_shared.state.lock().unwrap();
                    guard.writing = false;
                    worker_shared.ready.notify_all();
                }
            })
            .map_err(|error| error.to_string())?;
        Ok(Self {
            shared,
            thread: Mutex::new(Some(thread)),
        })
    }

    pub fn submit(&self, state: InventoryViewState) {
        let mut guard = self.shared.state.lock().unwrap();
        if guard.closed {
            return;
        }
        guard.pending = Some(state);
        self.shared.ready.notify_all();
    }

    pub fn wait_idle(&self) {
        let mut guard = self.shared.state.lock().unwrap();
        while guard.pending.is_some() || guard.writing {
            guard = self.shared.ready.wait(guard).unwrap();
        }
    }
}

impl Drop for InventoryViewStateWriter {
    fn drop(&mut self) {
        {
            let mut guard = self.shared.state.lock().unwrap();
            guard.closed = true;
        }
        self.shared.ready.notify_all();
        if let Some(thread) = self.thread.lock().unwrap().take() {
            let _ = thread.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_save_and_background_writer_keep_the_last_state() {
        let temporary = tempfile::tempdir().unwrap();
        let path = temporary
            .path()
            .join("WCleaner")
            .join("inventory-view.json");
        let initial = InventoryViewState {
            sort_column: InventoryColumn::Size,
            ..Default::default()
        };
        save_inventory_view_state_to(&path, &initial).unwrap();
        assert_eq!(load_inventory_view_state_from(&path).unwrap(), initial);

        let mut invalid = initial.clone();
        invalid.visible_columns.push(InventoryColumn::Name);
        let before = std::fs::read(&path).unwrap();
        assert!(save_inventory_view_state_to(&path, &invalid).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), before);

        let (failed, failures) = std::sync::mpsc::channel();
        let report = move |error| failed.send(error).unwrap();
        let writer = InventoryViewStateWriter::spawn(path.clone(), report).unwrap();
        writer.submit(invalid);
        writer.wait_idle();
        assert!(failures.try_recv().is_ok());
        let mut last = initial;
        for index in 0..200u32 {
            last.sort_column = if index % 2 == 0 {
                InventoryColumn::Version
            } else {
                InventoryColumn::Size
            };
            last.comments
                .insert("marker".to_owned(), format!("value-{index}"));
            writer.submit(last.clone());
        }
        writer.wait_idle();
        assert_eq!(load_inventory_view_state_from(&path).unwrap(), last);
        assert!(failures.try_recv().is_err());
        drop(writer);
        let leftovers = std::fs::read_dir(path.parent().unwrap())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().contains(".tmp"))
            .count();
        assert_eq!(leftovers, 0);
    }
}
