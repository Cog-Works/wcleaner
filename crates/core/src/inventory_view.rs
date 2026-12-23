//! Inventory presentation state shared by the desktop shell and tests.
//!
//! This module is deliberately cosmetic. It contains no approval, cleanup
//! consent, uninstall credential, or executable instruction state. Selections
//! are runtime targeting state only and are never persisted across restarts.

use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::sync::{Arc, Condvar, Mutex};

use crate::{InstallEntry, install_entry_identity_hash};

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
    pub entry: InstallEntry,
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
    Entry(Rc<InventoryRow>),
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
    Entry(Rc<InventoryRow>),
    IconSet(Vec<Rc<InventoryRow>>),
}

impl InventoryVisualRow {
    pub fn key(&self) -> InventoryRowKey {
        match self {
            Self::GroupHeader { name, .. } => InventoryRowKey::Group(name.clone()),
            Self::Entry(row) => InventoryRowKey::Entry(row.entry.stable_id.clone()),
            Self::IconSet(rows) => InventoryRowKey::EntrySet(
                rows.iter().map(|row| row.entry.stable_id.clone()).collect(),
            ),
        }
    }
}

/// Project list rows into visual rows without dropping or reordering entries.
/// Group boundaries flush icon card batches so a card row never spans groups.
pub fn visual_inventory_rows(
    projection: &InventoryProjection,
    mode: InventoryViewMode,
) -> Vec<InventoryVisualRow> {
    fn flush_icons(visual: &mut Vec<InventoryVisualRow>, pending: &mut Vec<Rc<InventoryRow>>) {
        if !pending.is_empty() {
            visual.push(InventoryVisualRow::IconSet(std::mem::take(pending)));
        }
    }

    let mut visual = Vec::new();
    let mut pending_icons = Vec::<Rc<InventoryRow>>::new();
    for row in &projection.rows {
        match row {
            InventoryListRow::GroupHeader { name, count } => {
                flush_icons(&mut visual, &mut pending_icons);
                visual.push(InventoryVisualRow::GroupHeader {
                    name: name.clone(),
                    count: *count,
                });
            }
            InventoryListRow::Entry(entry_row) if mode == InventoryViewMode::Icons => {
                pending_icons.push(Rc::clone(entry_row));
                if pending_icons.len() == INVENTORY_ICON_VIEW_COLUMNS {
                    flush_icons(&mut visual, &mut pending_icons);
                }
            }
            InventoryListRow::Entry(entry_row) => {
                visual.push(InventoryVisualRow::Entry(Rc::clone(entry_row)));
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
pub fn is_probable_update_entry(entry: &InstallEntry) -> bool {
    let name = entry.display_name.to_lowercase();
    let leaf = entry
        .registry_key
        .as_deref()
        .unwrap_or_default()
        .rsplit('\\')
        .next()
        .unwrap_or_default()
        .to_lowercase();
    let kb_shape = |value: &str| {
        value.len() >= 5
            && value.starts_with("kb")
            && value[2..]
                .chars()
                .take_while(|character| character.is_ascii_digit())
                .count()
                >= 3
    };
    kb_shape(&leaf)
        || kb_shape(
            name.split_whitespace()
                .next()
                .unwrap_or_default()
                .trim_end_matches(':'),
        )
        || name.starts_with("security update for")
        || name.starts_with("cumulative update for")
        || name.starts_with("update for microsoft windows")
        || name.starts_with("hotfix for")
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

fn normalized_text_order(left: Option<&str>, right: Option<&str>) -> Ordering {
    match (left, right) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Greater,
        (Some(_), None) => Ordering::Less,
        (Some(left), Some(right)) => left.cmp(right),
    }
}

fn optional_size_order(left: Option<u64>, right: Option<u64>) -> Ordering {
    match (left, right) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Greater,
        (Some(_), None) => Ordering::Less,
        (Some(left), Some(right)) => left.cmp(&right),
    }
}

fn normalized_install_date(value: Option<&str>) -> Option<String> {
    let compact = value?
        .chars()
        .filter(|character| character.is_ascii_digit())
        .collect::<String>();
    (compact.len() == 8).then_some(compact)
}

/// Per-entry display keys normalized once per inventory revision. Sorting
/// compares these strings and numbers directly instead of lowercasing or
/// formatting fields inside every O(n log n) comparison.
#[derive(Clone, Debug)]
struct NormalizedEntry {
    entry_index: usize,
    display_name_lower: String,
    publisher_lower: Option<String>,
    version_lower: Option<String>,
    size_bytes: Option<u64>,
    kind_debug: String,
    install_date_normalized: Option<String>,
    install_date_epoch: Option<u64>,
    comment: String,
    comment_lower: String,
    uninstall_lower: Option<String>,
    registry_key_lower: Option<String>,
    website_lower: Option<String>,
    account_scope_debug: String,
    product_id_lower: Option<String>,
    is_update: bool,
    first_seen_epoch: Option<u64>,
}

fn normalize_entries(
    entries: &[InstallEntry],
    metadata: &BTreeMap<String, InventoryEntryMetadata>,
    state: &InventoryViewState,
) -> Vec<NormalizedEntry> {
    entries
        .iter()
        .enumerate()
        .map(|(entry_index, entry)| {
            let entry_metadata = metadata.get(&entry.stable_id);
            let install_date = entry_metadata.and_then(|metadata| metadata.install_date.as_deref());
            let comment = state
                .comments
                .get(&entry.stable_id)
                .cloned()
                .unwrap_or_default();
            NormalizedEntry {
                entry_index,
                display_name_lower: entry.display_name.to_lowercase(),
                publisher_lower: entry.publisher.as_deref().map(str::to_lowercase),
                version_lower: entry.version.as_deref().map(str::to_lowercase),
                size_bytes: entry.size_bytes,
                kind_debug: format!("{:?}", entry.kind),
                install_date_normalized: normalized_install_date(install_date),
                install_date_epoch: install_date.and_then(parse_install_date_epoch),
                comment_lower: comment.to_lowercase(),
                comment,
                uninstall_lower: entry.uninstall_command.as_deref().map(str::to_lowercase),
                registry_key_lower: entry.registry_key.as_deref().map(str::to_lowercase),
                website_lower: entry_metadata
                    .and_then(|metadata| metadata.website.as_deref())
                    .map(str::to_lowercase),
                account_scope_debug: format!("{:?}", entry.account_scope),
                product_id_lower: entry.product_id.as_deref().map(str::to_lowercase),
                is_update: is_probable_update_entry(entry),
                first_seen_epoch: state.first_seen_epoch.get(&entry.stable_id).copied(),
            }
        })
        .collect()
}

fn normalized_is_new(entry: &NormalizedEntry, now_epoch_seconds: u64) -> bool {
    let recent = |epoch: Option<u64>| {
        epoch.is_some_and(|epoch| {
            epoch <= now_epoch_seconds && now_epoch_seconds - epoch <= NEW_INSTALL_WINDOW_SECONDS
        })
    };
    recent(entry.install_date_epoch)
        || entry
            .first_seen_epoch
            .is_some_and(|first_seen| first_seen != 0 && recent(Some(first_seen)))
}

fn compare_normalized_rows(
    column: InventoryColumn,
    left: &NormalizedEntry,
    right: &NormalizedEntry,
    left_id: &str,
    right_id: &str,
) -> Ordering {
    let primary = match column {
        InventoryColumn::Name => left.display_name_lower.cmp(&right.display_name_lower),
        InventoryColumn::Size => optional_size_order(left.size_bytes, right.size_bytes),
        InventoryColumn::Version => normalized_text_order(
            left.version_lower.as_deref(),
            right.version_lower.as_deref(),
        ),
        InventoryColumn::Type => left.kind_debug.cmp(&right.kind_debug),
        InventoryColumn::InstallationDate => normalized_text_order(
            left.install_date_normalized.as_deref(),
            right.install_date_normalized.as_deref(),
        ),
        InventoryColumn::Company => normalized_text_order(
            left.publisher_lower.as_deref(),
            right.publisher_lower.as_deref(),
        ),
        InventoryColumn::Comment => left.comment_lower.cmp(&right.comment_lower),
        InventoryColumn::UninstallString => normalized_text_order(
            left.uninstall_lower.as_deref(),
            right.uninstall_lower.as_deref(),
        ),
        InventoryColumn::RegistryKey => normalized_text_order(
            left.registry_key_lower.as_deref(),
            right.registry_key_lower.as_deref(),
        ),
        InventoryColumn::Website => normalized_text_order(
            left.website_lower.as_deref(),
            right.website_lower.as_deref(),
        ),
        InventoryColumn::AccountScope => left.account_scope_debug.cmp(&right.account_scope_debug),
        InventoryColumn::ProductId => normalized_text_order(
            left.product_id_lower.as_deref(),
            right.product_id_lower.as_deref(),
        ),
    };
    primary
        .then_with(|| left.display_name_lower.cmp(&right.display_name_lower))
        .then_with(|| left_id.cmp(right_id))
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

fn project_from_normalized(
    normalized: &[NormalizedEntry],
    entries: &[InstallEntry],
    metadata: &BTreeMap<String, InventoryEntryMetadata>,
    state: &InventoryViewState,
    query: &str,
    now_epoch_seconds: u64,
) -> InventoryProjection {
    let mut rows = Vec::new();
    let mut hidden_excluded = 0;
    let mut system_excluded = 0;
    for (normalized_index, normalized_entry) in normalized.iter().enumerate() {
        let entry = &entries[normalized_entry.entry_index];
        if !state.include_hidden && entry.hidden {
            hidden_excluded += 1;
            continue;
        }
        if !state.include_system && entry.system_component {
            system_excluded += 1;
            continue;
        }
        if state.updates_only && !normalized_entry.is_update {
            continue;
        }
        let is_new = normalized_is_new(normalized_entry, now_epoch_seconds);
        if state.new_only && !is_new {
            continue;
        }
        if !query.is_empty()
            && !normalized_entry.display_name_lower.contains(query)
            && !normalized_entry
                .publisher_lower
                .as_deref()
                .unwrap_or_default()
                .contains(query)
            && !normalized_entry.comment_lower.contains(query)
        {
            continue;
        }
        let entry_metadata = metadata.get(&entry.stable_id);
        rows.push((
            normalized_index,
            InventoryRow {
                entry: entry.clone(),
                install_date: entry_metadata.and_then(|metadata| metadata.install_date.clone()),
                website: entry_metadata.and_then(|metadata| metadata.website.clone()),
                update_link: entry_metadata.and_then(|metadata| metadata.update_link.clone()),
                help_link: entry_metadata.and_then(|metadata| metadata.help_link.clone()),
                display_icon: entry_metadata.and_then(|metadata| metadata.display_icon.clone()),
                comment: normalized_entry.comment.clone(),
                is_update: normalized_entry.is_update,
                is_new,
                selected: state.selected_ids.contains(&entry.stable_id),
            },
        ));
    }
    let descending = state.sort_direction == InventorySortDirection::Descending;
    rows.sort_by(|(left_index, left), (right_index, right)| {
        let ordering = compare_normalized_rows(
            state.sort_column,
            &normalized[*left_index],
            &normalized[*right_index],
            &left.entry.stable_id,
            &right.entry.stable_id,
        );
        if descending {
            ordering.reverse()
        } else {
            ordering
        }
    });
    let visible_entries = rows.len();
    let list_rows = if state.group_mode == InventoryGroupMode::None {
        rows.into_iter()
            .map(|(_, row)| InventoryListRow::Entry(Rc::new(row)))
            .collect()
    } else {
        let mut groups = BTreeMap::<String, Vec<InventoryRow>>::new();
        for (_, row) in rows {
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
                    .map(|row| InventoryListRow::Entry(Rc::new(row))),
            );
        }
        list_rows
    };
    InventoryProjection {
        rows: list_rows,
        visible_entries,
        total_entries: entries.len(),
        hidden_excluded,
        system_excluded,
        filters_active: state.new_only
            || state.updates_only
            || !state.include_hidden
            || !state.include_system,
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
    let query = search.trim().to_lowercase();
    let normalized = normalize_entries(entries, metadata, state);
    project_from_normalized(
        &normalized,
        entries,
        metadata,
        state,
        &query,
        now_epoch_seconds,
    )
}

#[derive(Clone, Debug)]
struct BaseKey {
    inventory_revision: u64,
    comments: BTreeMap<String, String>,
    first_seen_epoch: BTreeMap<String, u64>,
}

impl BaseKey {
    fn matches(&self, inventory_revision: u64, state: &InventoryViewState) -> bool {
        self.inventory_revision == inventory_revision
            && self.comments == state.comments
            && self.first_seen_epoch == state.first_seen_epoch
    }
}

struct BaseCache {
    key: BaseKey,
    entries: Vec<NormalizedEntry>,
}

struct ProjectionKey {
    base_generation: u64,
    query: String,
    now_epoch_seconds: u64,
    sort_column: InventoryColumn,
    sort_direction: InventorySortDirection,
    group_mode: InventoryGroupMode,
    include_hidden: bool,
    include_system: bool,
    new_only: bool,
    updates_only: bool,
    custom_groups: BTreeMap<String, String>,
}

impl ProjectionKey {
    fn matches(
        &self,
        base_generation: u64,
        query: &str,
        state: &InventoryViewState,
        now_epoch_seconds: u64,
    ) -> bool {
        self.base_generation == base_generation
            && self.query == query
            && self.now_epoch_seconds == now_epoch_seconds
            && self.sort_column == state.sort_column
            && self.sort_direction == state.sort_direction
            && self.group_mode == state.group_mode
            && self.include_hidden == state.include_hidden
            && self.include_system == state.include_system
            && self.new_only == state.new_only
            && self.updates_only == state.updates_only
            && self.custom_groups == state.custom_groups
    }
}

struct ProjectionCache {
    key: ProjectionKey,
    selected_ids: BTreeSet<String>,
    projection: Rc<InventoryProjection>,
}

struct VisualCache {
    projection: Rc<InventoryProjection>,
    mode: InventoryViewMode,
    rows: Rc<Vec<InventoryVisualRow>>,
}

/// Revision-keyed projection cache for the desktop programs surface.
///
/// The inventory revision must change whenever `entries` or `metadata`
/// changes. Normalized keys are rebuilt only when that revision, comments or
/// first-seen data changes; view/filter/search/sort/group changes reuse them.
/// Runtime selection is refreshed by sharing unchanged row snapshots instead
/// of rebuilding membership or re-sorting. Focus is deliberately not an input.
#[derive(Default)]
pub struct InventoryProjectionCache {
    base: Option<BaseCache>,
    base_generation: u64,
    projection: Option<ProjectionCache>,
    visual: Option<VisualCache>,
    base_builds: u64,
    projection_builds: u64,
    selection_updates: u64,
    visual_builds: u64,
}

impl InventoryProjectionCache {
    pub fn project(
        &mut self,
        inventory_revision: u64,
        state: &InventoryViewState,
        entries: &[InstallEntry],
        metadata: &BTreeMap<String, InventoryEntryMetadata>,
        search: &str,
        now_epoch_seconds: u64,
    ) -> Rc<InventoryProjection> {
        let query = search.trim().to_lowercase();
        let base_matches = self
            .base
            .as_ref()
            .is_some_and(|base| base.key.matches(inventory_revision, state));
        if !base_matches {
            let key = BaseKey {
                inventory_revision,
                comments: state.comments.clone(),
                first_seen_epoch: state.first_seen_epoch.clone(),
            };
            let entries = normalize_entries(entries, metadata, state);
            self.base = Some(BaseCache { key, entries });
            self.base_builds += 1;
            self.base_generation = self.base_generation.wrapping_add(1);
        }
        let base_generation = self.base_generation;
        let projection_matches = self.projection.as_ref().is_some_and(|cached| {
            cached
                .key
                .matches(base_generation, &query, state, now_epoch_seconds)
        });
        if projection_matches && let Some(cached) = self.projection.as_mut() {
            if cached.selected_ids == state.selected_ids {
                return Rc::clone(&cached.projection);
            }
            let refreshed = Rc::new(refresh_projection_selection(
                &cached.projection,
                &state.selected_ids,
            ));
            cached.selected_ids = state.selected_ids.clone();
            cached.projection = Rc::clone(&refreshed);
            self.selection_updates += 1;
            return refreshed;
        }
        let projection = {
            let base = self.base.as_ref().expect("base cache was populated");
            Rc::new(project_from_normalized(
                &base.entries,
                entries,
                metadata,
                state,
                &query,
                now_epoch_seconds,
            ))
        };
        self.projection = Some(ProjectionCache {
            key: ProjectionKey {
                base_generation,
                query,
                now_epoch_seconds,
                sort_column: state.sort_column,
                sort_direction: state.sort_direction,
                group_mode: state.group_mode,
                include_hidden: state.include_hidden,
                include_system: state.include_system,
                new_only: state.new_only,
                updates_only: state.updates_only,
                custom_groups: state.custom_groups.clone(),
            },
            selected_ids: state.selected_ids.clone(),
            projection: Rc::clone(&projection),
        });
        self.projection_builds += 1;
        projection
    }

    pub fn visual_rows(
        &mut self,
        projection: &Rc<InventoryProjection>,
        mode: InventoryViewMode,
    ) -> Rc<Vec<InventoryVisualRow>> {
        if let Some(cached) = &self.visual
            && cached.mode == mode
            && Rc::ptr_eq(&cached.projection, projection)
        {
            return Rc::clone(&cached.rows);
        }
        let rows = Rc::new(visual_inventory_rows(projection, mode));
        self.visual_builds += 1;
        self.visual = Some(VisualCache {
            projection: Rc::clone(projection),
            mode,
            rows: Rc::clone(&rows),
        });
        rows
    }

    pub fn base_builds(&self) -> u64 {
        self.base_builds
    }

    pub fn projection_builds(&self) -> u64 {
        self.projection_builds
    }

    pub fn selection_updates(&self) -> u64 {
        self.selection_updates
    }

    pub fn visual_builds(&self) -> u64 {
        self.visual_builds
    }
}

fn refresh_projection_selection(
    projection: &InventoryProjection,
    selected_ids: &BTreeSet<String>,
) -> InventoryProjection {
    let rows = projection
        .rows
        .iter()
        .map(|row| match row {
            InventoryListRow::GroupHeader { name, count } => InventoryListRow::GroupHeader {
                name: name.clone(),
                count: *count,
            },
            InventoryListRow::Entry(row) => {
                let selected = selected_ids.contains(&row.entry.stable_id);
                if row.selected == selected {
                    InventoryListRow::Entry(Rc::clone(row))
                } else {
                    let mut refreshed = (**row).clone();
                    refreshed.selected = selected;
                    InventoryListRow::Entry(Rc::new(refreshed))
                }
            }
        })
        .collect();
    InventoryProjection {
        rows,
        visible_entries: projection.visible_entries,
        total_entries: projection.total_entries,
        hidden_excluded: projection.hidden_excluded,
        system_excluded: projection.system_excluded,
        filters_active: projection.filters_active,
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
        let mut causes = Vec::new();
        if !search.trim().is_empty() {
            causes.push("search");
        }
        if state.new_only {
            causes.push("new-install filter");
        }
        if state.updates_only {
            causes.push("updates filter");
        }
        if !state.include_hidden || !state.include_system {
            causes.push("hidden/system visibility filters");
        }
        return Some(format!(
            "No programs match the composed {}. Clear search or broaden the visibility filters; nothing was changed.",
            if causes.is_empty() {
                "filters".to_string()
            } else {
                causes.join(" and ")
            }
        ));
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
pub fn merge_inventory_entries(
    previous: &[InstallEntry],
    refreshed: Vec<InstallEntry>,
) -> InventoryMerge {
    let previous_by_id = previous
        .iter()
        .map(|entry| (entry.stable_id.clone(), entry))
        .collect::<BTreeMap<_, _>>();
    let mut seen = BTreeSet::new();
    let mut summary = InventoryMergeSummary::default();
    let mut entries = Vec::with_capacity(refreshed.len());
    for entry in refreshed {
        seen.insert(entry.stable_id.clone());
        if let Some(previous_entry) = previous_by_id.get(&entry.stable_id) {
            if install_entry_identity_hash(previous_entry) == install_entry_identity_hash(&entry) {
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
    last_error: Option<String>,
}

/// One coalescing background writer for cosmetic view-state saves. Submitting
/// while a write is in flight replaces any queued state with the newest one;
/// every file replacement is atomic, and errors remain readable for the shell.
pub struct InventoryViewStateWriter {
    shared: Arc<ViewStateWriterShared>,
    thread: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl InventoryViewStateWriter {
    pub fn spawn(path: PathBuf) -> Result<Self, String> {
        let shared = Arc::new(ViewStateWriterShared {
            state: Mutex::new(ViewStateWriterState {
                pending: None,
                writing: false,
                closed: false,
                last_error: None,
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
                    guard = worker_shared.state.lock().unwrap();
                    guard.writing = false;
                    match outcome {
                        Ok(()) => guard.last_error = None,
                        Err(error) => guard.last_error = Some(error),
                    }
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

    pub fn take_error(&self) -> Option<String> {
        self.shared.state.lock().unwrap().last_error.take()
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
    use crate::{AccountScope, InstallKind, RegistryView};

    fn entry(
        id: &str,
        name: &str,
        publisher: Option<&str>,
        size: Option<u64>,
        version: Option<&str>,
    ) -> InstallEntry {
        InstallEntry {
            stable_id: id.to_owned(),
            display_name: name.to_owned(),
            version: version.map(str::to_owned),
            publisher: publisher.map(str::to_owned),
            install_location: Some(format!(r"C:\Program Files\{id}")),
            uninstall_command: Some(format!(r"C:\Program Files\{id}\uninstall.exe")),
            quiet_uninstall_command: None,
            registry_key: Some(format!(
                r"HKLM\Software\Microsoft\Windows\CurrentVersion\Uninstall\{id}"
            )),
            product_id: Some(format!("{{{id}}}")),
            owner_sid: None,
            registry_view: Some(RegistryView::X64),
            account_scope: AccountScope::Machine,
            kind: InstallKind::Exe,
            size_bytes: size,
            system_component: false,
            hidden: false,
        }
    }

    fn metadata(install_date: &str, website: &str) -> InventoryEntryMetadata {
        InventoryEntryMetadata {
            install_date: Some(install_date.to_owned()),
            website: Some(website.to_owned()),
            ..Default::default()
        }
    }

    fn row_ids(projection: &InventoryProjection) -> Vec<(String, bool)> {
        projection
            .rows
            .iter()
            .filter_map(|row| match row {
                InventoryListRow::Entry(row) => Some((row.entry.stable_id.clone(), row.selected)),
                InventoryListRow::GroupHeader { .. } => None,
            })
            .collect()
    }

    #[test]
    fn projection_cache_matches_direct_projection_and_isolates_selection() {
        let mut entries = vec![
            entry("a", "Alpha Suite", Some("Contoso"), Some(100), Some("2.0")),
            entry("b", "beta tool", Some("Fabrikam"), None, Some("1.0")),
            entry("c", "Gamma Suite", Some("Contoso"), Some(100), None),
            entry("d", "Delta Tool", None, None, Some("1.0")),
        ];
        entries[3].hidden = true;
        entries[1].system_component = true;
        let metadata = BTreeMap::from([
            ("a".to_owned(), metadata("20240101", "https://a.example")),
            ("b".to_owned(), metadata("20240102", "https://b.example")),
            ("c".to_owned(), metadata("20240103", "https://c.example")),
        ]);
        let now = 1_767_830_400u64;
        let mut state = InventoryViewState {
            group_mode: InventoryGroupMode::Custom,
            sort_column: InventoryColumn::Size,
            sort_direction: InventorySortDirection::Descending,
            include_hidden: true,
            include_system: true,
            ..Default::default()
        };
        state
            .comments
            .insert("a".to_owned(), "measurement tools".into());
        state
            .custom_groups
            .insert("a".to_owned(), "Internet".into());
        state.selected_ids.insert("b".to_owned());

        let mut cache = InventoryProjectionCache::default();
        let cached = cache.project(7, &state, &entries, &metadata, "", now);
        let direct = project_inventory(&state, &entries, &metadata, "", now);
        assert_eq!(*cached, direct);
        let initial_rows = row_ids(&cached);
        assert_eq!(cache.projection_builds(), 1);
        assert_eq!(cache.base_builds(), 1);

        // Repeated renders (focus or status updates) reuse the same snapshot.
        let repeated = cache.project(7, &state, &entries, &metadata, "", now);
        assert!(Rc::ptr_eq(&cached, &repeated));
        assert_eq!(cache.projection_builds(), 1);

        // Selection changes refresh only the changed rows; membership and
        // sorting are untouched.
        state.selected_ids.insert("a".to_owned());
        let selected = cache.project(7, &state, &entries, &metadata, "", now);
        assert!(!Rc::ptr_eq(&cached, &selected));
        assert_eq!(cache.projection_builds(), 1);
        assert_eq!(cache.selection_updates(), 1);
        let fresh = project_inventory(&state, &entries, &metadata, "", now);
        assert_eq!(row_ids(&selected), row_ids(&fresh));
        assert_eq!(
            row_ids(&cached),
            initial_rows,
            "an older snapshot must keep its own selection flags"
        );
        assert!(row_ids(&selected).contains(&("a".to_owned(), true)));

        // Search/filter/sort changes reuse normalized base keys.
        let searched = cache.project(7, &state, &entries, &metadata, "suite", now);
        let direct_searched = project_inventory(&state, &entries, &metadata, "suite", now);
        assert_eq!(*searched, direct_searched);
        assert_eq!(cache.base_builds(), 1);
        assert_eq!(cache.projection_builds(), 2);

        // Comment/group changes invalidate exactly what consumes them.
        state.set_comment("b", "beta note").expect("valid comment");
        let commented = cache.project(7, &state, &entries, &metadata, "", now);
        assert_eq!(
            *commented,
            project_inventory(&state, &entries, &metadata, "", now)
        );
        assert_eq!(cache.base_builds(), 2);
        state
            .assign_group(&["b".to_owned()], "Development")
            .expect("valid group");
        let grouped = cache.project(7, &state, &entries, &metadata, "", now);
        assert_eq!(
            *grouped,
            project_inventory(&state, &entries, &metadata, "", now)
        );
        assert_eq!(cache.base_builds(), 2);

        // A new inventory revision invalidates the normalized keys.
        entries.push(entry(
            "e",
            "Epsilon",
            Some("Contoso"),
            Some(50),
            Some("1.0"),
        ));
        let revised = cache.project(8, &state, &entries, &metadata, "", now);
        assert_eq!(
            *revised,
            project_inventory(&state, &entries, &metadata, "", now)
        );
        assert_eq!(cache.base_builds(), 3);
    }

    #[test]
    fn large_inventory_selection_churn_does_not_resort_or_reclone_visual_rows() {
        let entries = (0..10_000)
            .map(|index| {
                entry(
                    &format!("id-{index:05}"),
                    &format!("Program {index:05}"),
                    Some(if index % 2 == 0 {
                        "Contoso"
                    } else {
                        "Fabrikam"
                    }),
                    if index % 5 == 0 {
                        None
                    } else {
                        Some((index % 7) as u64)
                    },
                    Some("1.0"),
                )
            })
            .collect::<Vec<_>>();
        let metadata = BTreeMap::new();
        let now = 1_767_830_400u64;
        let mut state = InventoryViewState {
            group_mode: InventoryGroupMode::None,
            sort_column: InventoryColumn::Size,
            sort_direction: InventorySortDirection::Descending,
            ..Default::default()
        };
        let mut cache = InventoryProjectionCache::default();
        let projection = cache.project(1, &state, &entries, &metadata, "", now);
        assert_eq!(cache.projection_builds(), 1);
        assert_eq!(cache.base_builds(), 1);

        let visual = cache.visual_rows(&projection, InventoryViewMode::Details);
        assert_eq!(cache.visual_builds(), 1);
        let projection_rows = projection
            .rows
            .iter()
            .filter_map(|row| match row {
                InventoryListRow::Entry(row) => Some(Rc::clone(row)),
                InventoryListRow::GroupHeader { .. } => None,
            })
            .collect::<Vec<_>>();
        let visual_rows = visual
            .iter()
            .filter_map(|row| match row {
                InventoryVisualRow::Entry(row) => Some(Rc::clone(row)),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(projection_rows.len(), visual_rows.len());
        assert!(
            projection_rows
                .iter()
                .zip(&visual_rows)
                .all(|(left, right)| Rc::ptr_eq(left, right)),
            "visual rows must share the projection snapshot instead of deep cloning"
        );

        for index in 0..100 {
            let id = format!("id-{:05}", (index * 97) % entries.len());
            state.toggle_selected(&id);
            let next = cache.project(1, &state, &entries, &metadata, "", now);
            let visual = cache.visual_rows(&next, InventoryViewMode::Icons);
            assert_eq!(
                visual.len(),
                entries.len().div_ceil(INVENTORY_ICON_VIEW_COLUMNS)
            );
        }
        assert_eq!(
            cache.projection_builds(),
            1,
            "selection changes must not rebuild or re-sort membership"
        );
        assert_eq!(cache.base_builds(), 1);
        assert_eq!(cache.selection_updates(), 100);
        assert!(cache.visual_builds() >= 100);

        // Parity check on the final selection against the direct projection.
        let cached = cache.project(1, &state, &entries, &metadata, "", now);
        let direct = project_inventory(&state, &entries, &metadata, "", now);
        assert_eq!(row_ids(&cached), row_ids(&direct));
    }

    #[test]
    fn visual_icon_batches_never_cross_group_boundaries() {
        let entries = vec![
            entry("a", "Alpha", Some("Contoso"), Some(1), Some("1")),
            entry("b", "Beta", Some("Fabrikam"), Some(2), Some("1")),
            entry("c", "Gamma", Some("Contoso"), Some(3), Some("1")),
        ];
        let state = InventoryViewState {
            group_mode: InventoryGroupMode::Publisher,
            sort_column: InventoryColumn::Name,
            sort_direction: InventorySortDirection::Ascending,
            ..Default::default()
        };
        let projection = project_inventory(&state, &entries, &BTreeMap::new(), "", 0);
        let visual = visual_inventory_rows(&projection, InventoryViewMode::Icons);
        let mut groups = 0;
        let mut icons = 0;
        for row in &visual {
            match row {
                InventoryVisualRow::GroupHeader { .. } => groups += 1,
                InventoryVisualRow::IconSet(rows) => {
                    icons += rows.len();
                    assert!(rows.len() <= INVENTORY_ICON_VIEW_COLUMNS);
                }
                InventoryVisualRow::Entry(_) => panic!("icons mode uses icon sets"),
            }
        }
        assert_eq!(groups, 2);
        assert_eq!(icons, 3);
    }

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

        let writer = InventoryViewStateWriter::spawn(path.clone()).unwrap();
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
        drop(writer);
        let leftovers = std::fs::read_dir(path.parent().unwrap())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().contains(".tmp"))
            .count();
        assert_eq!(leftovers, 0);
    }
}
