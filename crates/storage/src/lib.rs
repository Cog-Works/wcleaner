use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;
use wcleaner_core::{CleanupTarget, OperationPlan, stable_hex_digest};

const SCHEMA_VERSION: i64 = 4;

/// Maximum number of item previews included in a page-first history summary.
const HISTORY_SUMMARY_PREVIEW_ITEMS: usize = 8;

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("cleanup or reconciliation already active: {0}")]
    CleanupLock(String),
    #[error(transparent)]
    Sqlite(#[from] rusqlite::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error("unsupported database schema version {0}")]
    UnsupportedSchema(i64),
    #[error("database integrity check failed: {0}")]
    CorruptDatabase(String),
    #[error("injected migration failure")]
    InjectedMigrationFailure,
    #[error("injected checkpoint failure")]
    InjectedCheckpointFailure,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum OperationState {
    Planned,
    AwaitingApproval,
    Running,
    Interrupted,
    PendingRestart,
    Completed,
    Failed,
    Cancelled,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum OperationItemState {
    Pending,
    InProgress,
    Completed,
    Skipped,
    Failed,
    Interrupted,
    PendingRestart,
}

impl OperationItemState {
    fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::InProgress => "in_progress",
            Self::Completed => "completed",
            Self::Skipped => "skipped",
            Self::Failed => "failed",
            Self::Interrupted => "interrupted",
            Self::PendingRestart => "pending_restart",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct OperationRetentionReport {
    pub purged_operation_ids: Vec<String>,
    pub retained_unfinished_operation_ids: Vec<String>,
    pub retained_rollback_evidence_operation_ids: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct OperationItemRecord {
    pub item_key: String,
    pub state: String,
    pub target_json: String,
    pub payload_json: String,
    pub updated_epoch_seconds: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct OperationJournalEntryRecord {
    pub transition: String,
    pub payload_json: String,
    pub created_epoch_seconds: u64,
}

fn query_operation_ids_with_journal_transition(
    conn: &Connection,
    transition: &str,
) -> Result<Vec<String>, StorageError> {
    let mut stmt = conn.prepare(
        "SELECT DISTINCT operation_id
         FROM journal_entries
         WHERE transition = ?1
         ORDER BY operation_id",
    )?;
    let rows = stmt.query_map(params![transition], |row| row.get::<_, String>(0))?;
    Ok(rows.collect::<Result<Vec<_>, _>>()?)
}

fn query_operation_journal_entries_for_ids(
    conn: &Connection,
    operation_ids: &[String],
) -> Result<BTreeMap<String, Vec<OperationJournalEntryRecord>>, StorageError> {
    let mut grouped: BTreeMap<String, Vec<OperationJournalEntryRecord>> = BTreeMap::new();
    for chunk in operation_ids.chunks(500) {
        let placeholders = vec!["?"; chunk.len()].join(",");
        let sql = format!(
            "SELECT operation_id, transition, payload_json, created_epoch_seconds
             FROM journal_entries
             WHERE operation_id IN ({placeholders})
             ORDER BY operation_id, created_epoch_seconds, rowid"
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(chunk.iter()), |row| {
            Ok((
                row.get::<_, String>(0)?,
                OperationJournalEntryRecord {
                    transition: row.get(1)?,
                    payload_json: row.get(2)?,
                    created_epoch_seconds: row.get::<_, i64>(3)?.max(0) as u64,
                },
            ))
        })?;
        for row in rows {
            let (operation_id, entry) = row?;
            grouped.entry(operation_id).or_default().push(entry);
        }
    }
    Ok(grouped)
}

fn query_operation_journal_entries(
    conn: &Connection,
    operation_id: &str,
) -> Result<Vec<OperationJournalEntryRecord>, StorageError> {
    let mut stmt = conn.prepare(
        "SELECT transition, payload_json, created_epoch_seconds
         FROM journal_entries
         WHERE operation_id = ?1
         ORDER BY created_epoch_seconds, rowid",
    )?;
    let rows = stmt.query_map(params![operation_id], |row| {
        Ok(OperationJournalEntryRecord {
            transition: row.get(0)?,
            payload_json: row.get(1)?,
            created_epoch_seconds: row.get::<_, i64>(2)?.max(0) as u64,
        })
    })?;
    Ok(rows.collect::<Result<Vec<_>, _>>()?)
}

impl OperationState {
    fn as_str(&self) -> &'static str {
        match self {
            Self::Planned => "planned",
            Self::AwaitingApproval => "awaiting_approval",
            Self::Running => "running",
            Self::Interrupted => "interrupted",
            Self::PendingRestart => "pending_restart",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }
}

pub fn operation_item_key(target: &CleanupTarget) -> Result<String, StorageError> {
    Ok(stable_hex_digest(serde_json::to_string(target)?.as_bytes()))
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct OperationHistoryRecord {
    pub operation_id: String,
    pub module: String,
    pub account_scope: String,
    pub state: String,
    pub created_epoch_seconds: u64,
    pub updated_epoch_seconds: u64,
    pub items: Vec<OperationItemRecord>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct OperationItemPreview {
    pub item_key: String,
    pub state: String,
    pub updated_epoch_seconds: u64,
}

/// Page-first history summary without item payloads or full targets.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct OperationHistorySummary {
    pub operation_id: String,
    pub module: String,
    pub account_scope: String,
    pub state: String,
    pub created_epoch_seconds: u64,
    pub updated_epoch_seconds: u64,
    pub total_items: usize,
    pub terminal_items: usize,
    pub item_state_counts: BTreeMap<String, usize>,
    pub preview_items: Vec<OperationItemPreview>,
}

const PROGRESS_TERMINAL_ITEM_STATES_SQL: &str = "('completed', 'skipped', 'failed', 'interrupted')";
const ROLLBACK_EVIDENCE_TRANSITION: &str = "evidence:backup-rollback";

fn query_operation_history_summaries(
    conn: &Connection,
    limit: usize,
) -> Result<Vec<OperationHistorySummary>, StorageError> {
    let limit = i64::try_from(limit).unwrap_or(i64::MAX);
    let mut stmt = conn.prepare(
        "SELECT id, module, account_scope, state, created_epoch_seconds, updated_epoch_seconds
         FROM operations
         ORDER BY created_epoch_seconds DESC, id DESC
         LIMIT ?1",
    )?;
    let page = stmt
        .query_map(params![limit], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, i64>(4)?.max(0) as u64,
                row.get::<_, i64>(5)?.max(0) as u64,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    drop(stmt);
    if page.is_empty() {
        return Ok(Vec::new());
    }
    let mut counts = BTreeMap::<String, BTreeMap<String, usize>>::new();
    let mut count_stmt = conn.prepare(
        "SELECT operation_id, state, COUNT(*)
         FROM operation_items
         WHERE operation_id IN (
             SELECT id FROM operations
             ORDER BY created_epoch_seconds DESC, id DESC
             LIMIT ?1
         )
         GROUP BY operation_id, state",
    )?;
    let count_rows = count_stmt.query_map(params![limit], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, i64>(2)?.max(0) as usize,
        ))
    })?;
    for row in count_rows {
        let (operation_id, state, count) = row?;
        counts.entry(operation_id).or_default().insert(state, count);
    }
    drop(count_stmt);
    let mut previews = BTreeMap::<String, Vec<OperationItemPreview>>::new();
    let mut preview_stmt = conn.prepare(
        "SELECT operation_id, item_key, state, updated_epoch_seconds
         FROM (
             SELECT operation_id, item_key, state, updated_epoch_seconds,
                    ROW_NUMBER() OVER (
                        PARTITION BY operation_id ORDER BY item_key
                    ) AS rank
             FROM operation_items
             WHERE operation_id IN (
                 SELECT id FROM operations
                 ORDER BY created_epoch_seconds DESC, id DESC
                 LIMIT ?1
             )
         )
         WHERE rank <= ?2
         ORDER BY operation_id, item_key",
    )?;
    let preview_limit = i64::try_from(HISTORY_SUMMARY_PREVIEW_ITEMS).unwrap_or(i64::MAX);
    let preview_rows = preview_stmt.query_map(params![limit, preview_limit], |row| {
        Ok((
            row.get::<_, String>(0)?,
            OperationItemPreview {
                item_key: row.get(1)?,
                state: row.get(2)?,
                updated_epoch_seconds: row.get::<_, i64>(3)?.max(0) as u64,
            },
        ))
    })?;
    for row in preview_rows {
        let (operation_id, preview) = row?;
        previews.entry(operation_id).or_default().push(preview);
    }
    drop(preview_stmt);
    Ok(page
        .into_iter()
        .map(
            |(operation_id, module, account_scope, state, created, updated)| {
                let state_counts = counts.remove(&operation_id).unwrap_or_default();
                let total_items = state_counts.values().sum();
                let terminal_items = state_counts
                    .iter()
                    .filter(|(state, _)| {
                        matches!(state.as_str(), "completed" | "skipped" | "failed")
                    })
                    .map(|(_, count)| *count)
                    .sum();
                OperationHistorySummary {
                    operation_id: operation_id.clone(),
                    module,
                    account_scope,
                    state,
                    created_epoch_seconds: created,
                    updated_epoch_seconds: updated,
                    total_items,
                    terminal_items,
                    item_state_counts: state_counts,
                    preview_items: previews.remove(&operation_id).unwrap_or_default(),
                }
            },
        )
        .collect())
}

fn query_operation_history_summary(
    conn: &Connection,
    operation_id: &str,
) -> Result<Option<OperationHistorySummary>, StorageError> {
    let row = conn
        .query_row(
            "SELECT id, module, account_scope, state, created_epoch_seconds, updated_epoch_seconds
             FROM operations
             WHERE id = ?1",
            params![operation_id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, i64>(4)?.max(0) as u64,
                    row.get::<_, i64>(5)?.max(0) as u64,
                ))
            },
        )
        .optional()?;
    let Some((operation_id, module, account_scope, state, created, updated)) = row else {
        return Ok(None);
    };
    let mut item_state_counts = BTreeMap::new();
    let mut stmt = conn.prepare(
        "SELECT state, COUNT(*)
         FROM operation_items
         WHERE operation_id = ?1
         GROUP BY state",
    )?;
    let rows = stmt.query_map(params![&operation_id], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, i64>(1)?.max(0) as usize,
        ))
    })?;
    for row in rows {
        let (state, count) = row?;
        item_state_counts.insert(state, count);
    }
    drop(stmt);
    let total_items = item_state_counts.values().sum();
    let terminal_items = item_state_counts
        .iter()
        .filter(|(state, _)| matches!(state.as_str(), "completed" | "skipped" | "failed"))
        .map(|(_, count)| *count)
        .sum();
    let mut preview_stmt = conn.prepare(
        "SELECT item_key, state, updated_epoch_seconds
         FROM operation_items
         WHERE operation_id = ?1
         ORDER BY item_key
         LIMIT ?2",
    )?;
    let preview_rows = preview_stmt.query_map(
        params![
            &operation_id,
            i64::try_from(HISTORY_SUMMARY_PREVIEW_ITEMS).unwrap_or(i64::MAX)
        ],
        |row| {
            Ok(OperationItemPreview {
                item_key: row.get(0)?,
                state: row.get(1)?,
                updated_epoch_seconds: row.get::<_, i64>(2)?.max(0) as u64,
            })
        },
    )?;
    let preview_items = preview_rows.collect::<Result<Vec<_>, _>>()?;
    Ok(Some(OperationHistorySummary {
        operation_id,
        module,
        account_scope,
        state,
        created_epoch_seconds: created,
        updated_epoch_seconds: updated,
        total_items,
        terminal_items,
        item_state_counts,
        preview_items,
    }))
}

fn query_operation_progress(
    conn: &Connection,
    operation_id: &str,
) -> Result<Option<(usize, usize)>, StorageError> {
    let row = conn
        .query_row(
            &format!(
                "SELECT COUNT(items.item_key),
                        COALESCE(SUM(CASE WHEN items.state IN {PROGRESS_TERMINAL_ITEM_STATES_SQL} THEN 1 ELSE 0 END), 0)
                 FROM operations
                 LEFT JOIN operation_items AS items ON items.operation_id = operations.id
                 WHERE operations.id = ?1
                 GROUP BY operations.id"
            ),
            params![operation_id],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?.max(0) as usize,
                    row.get::<_, i64>(1)?.max(0) as usize,
                ))
            },
        )
        .optional()?;
    Ok(row.map(|(total, terminal)| (terminal, total)))
}

fn operation_has_unresolved_rollback_evidence(
    conn: &Connection,
    operation_id: &str,
) -> Result<bool, StorageError> {
    let mut stmt = conn.prepare(
        "SELECT payload_json
         FROM journal_entries
         WHERE operation_id = ?1 AND transition = ?2
         ORDER BY id",
    )?;
    let rows = stmt.query_map(params![operation_id, ROLLBACK_EVIDENCE_TRANSITION], |row| {
        row.get::<_, String>(0)
    })?;
    let mut states = BTreeMap::<String, bool>::new();
    for row in rows {
        let payload = row?;
        let Ok(value) = serde_json::from_str::<serde_json::Value>(&payload) else {
            // Fail closed: an unreadable recovery event cannot prove resolution.
            return Ok(true);
        };
        let format_version = value.get("format_version").and_then(|v| v.as_u64());
        let event = value.get("event").and_then(|v| v.as_str());
        let evidence_operation = value.get("operation_id").and_then(|v| v.as_str());
        let backup_id = value.get("backup_id").and_then(|v| v.as_str());
        if format_version != Some(1)
            || evidence_operation != Some(operation_id)
            || backup_id.is_none_or(str::is_empty)
        {
            return Ok(true);
        }
        let resolved = match event {
            Some("completed") => true,
            Some("started" | "conflicted" | "failed") => false,
            _ => return Ok(true),
        };
        states.insert(backup_id.unwrap_or_default().to_string(), resolved);
    }
    Ok(states.values().any(|resolved| !*resolved))
}

fn query_operation_items_for_ids(
    conn: &Connection,
    operation_ids: &[String],
) -> Result<BTreeMap<String, Vec<OperationItemRecord>>, StorageError> {
    let mut grouped: BTreeMap<String, Vec<OperationItemRecord>> = BTreeMap::new();
    for chunk in operation_ids.chunks(500) {
        let placeholders = vec!["?"; chunk.len()].join(",");
        let sql = format!(
            "SELECT operation_id, item_key, state, target_json, payload_json, updated_epoch_seconds
             FROM operation_items
             WHERE operation_id IN ({placeholders})
             ORDER BY operation_id, item_key"
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(chunk.iter()), |row| {
            Ok((
                row.get::<_, String>(0)?,
                OperationItemRecord {
                    item_key: row.get(1)?,
                    state: row.get(2)?,
                    target_json: row.get(3)?,
                    payload_json: row.get(4)?,
                    updated_epoch_seconds: row.get::<_, i64>(5)?.max(0) as u64,
                },
            ))
        })?;
        for row in rows {
            let (operation_id, item) = row?;
            grouped.entry(operation_id).or_default().push(item);
        }
    }
    Ok(grouped)
}

fn query_readonly_operation_items(
    conn: &Connection,
    operation_id: &str,
) -> Result<Vec<OperationItemRecord>, StorageError> {
    let mut stmt = conn.prepare(
        "SELECT item_key, state, target_json, payload_json, updated_epoch_seconds
         FROM operation_items
         WHERE operation_id = ?1
         ORDER BY item_key",
    )?;
    let rows = stmt.query_map(params![operation_id], |row| {
        Ok(OperationItemRecord {
            item_key: row.get(0)?,
            state: row.get(1)?,
            target_json: row.get(2)?,
            payload_json: row.get(3)?,
            updated_epoch_seconds: row.get::<_, i64>(4)?.max(0) as u64,
        })
    })?;
    Ok(rows.collect::<Result<Vec<_>, _>>()?)
}

fn query_operation_history_record(
    conn: &Connection,
    operation_id: &str,
) -> Result<Option<OperationHistoryRecord>, StorageError> {
    let row = conn
        .query_row(
            "SELECT id, module, account_scope, state, created_epoch_seconds, updated_epoch_seconds
             FROM operations
             WHERE id = ?1",
            params![operation_id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, i64>(4)?.max(0) as u64,
                    row.get::<_, i64>(5)?.max(0) as u64,
                ))
            },
        )
        .optional()?;
    let Some((operation_id, module, account_scope, state, created, updated)) = row else {
        return Ok(None);
    };
    Ok(Some(OperationHistoryRecord {
        items: query_readonly_operation_items(conn, &operation_id)?,
        operation_id,
        module,
        account_scope,
        state,
        created_epoch_seconds: created,
        updated_epoch_seconds: updated,
    }))
}

/// Snapshot-only operation storage for diagnostics and reporting.
///
/// This type intentionally has no migration, write, checkpoint, or recovery API.
pub struct ReadOnlyStore {
    conn: Connection,
}

impl ReadOnlyStore {
    pub fn open_existing(path: impl AsRef<std::path::Path>) -> Result<Self, StorageError> {
        let path = path.as_ref();
        if !path.is_file() {
            return Err(StorageError::CorruptDatabase(format!(
                "database is missing: {}",
                path.display()
            )));
        }
        let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        conn.pragma_update(None, "busy_timeout", 5000i64)?;
        let integrity: String = conn.query_row("PRAGMA quick_check", [], |row| row.get(0))?;
        if integrity != "ok" {
            return Err(StorageError::CorruptDatabase(integrity));
        }
        let version: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        // v3 has the same required relations and only lacks additive query
        // indexes introduced in v4; read-only access remains safe until a
        // writable open performs the transactionally versioned migration.
        if !(3..=SCHEMA_VERSION).contains(&version) {
            return Err(StorageError::UnsupportedSchema(version));
        }
        // Validate required relations before callers depend on snapshots. Opening
        // an empty versioned SQLite file must fail rather than fabricate history.
        conn.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name IN ('operations', 'operation_items', 'journal_entries')",
            [],
            |row| row.get::<_, i64>(0),
        )
        .and_then(|count| {
            if count == 3 {
                Ok(())
            } else {
                Err(rusqlite::Error::InvalidQuery)
            }
        })?;
        Ok(Self { conn })
    }

    pub fn operation_journal_entries(
        &self,
        operation_id: &str,
    ) -> Result<Vec<OperationJournalEntryRecord>, StorageError> {
        query_operation_journal_entries(&self.conn, operation_id)
    }

    pub fn operation_journal_entries_for_ids(
        &self,
        operation_ids: &[String],
    ) -> Result<BTreeMap<String, Vec<OperationJournalEntryRecord>>, StorageError> {
        query_operation_journal_entries_for_ids(&self.conn, operation_ids)
    }

    pub fn operation_ids_with_journal_transition(
        &self,
        transition: &str,
    ) -> Result<Vec<String>, StorageError> {
        query_operation_ids_with_journal_transition(&self.conn, transition)
    }

    pub fn operation_history(
        &self,
        limit: usize,
    ) -> Result<Vec<OperationHistoryRecord>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, module, account_scope, state, created_epoch_seconds, updated_epoch_seconds
             FROM operations
             ORDER BY created_epoch_seconds DESC, id DESC
             LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![i64::try_from(limit).unwrap_or(i64::MAX)], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, i64>(4)?.max(0) as u64,
                row.get::<_, i64>(5)?.max(0) as u64,
            ))
        })?;
        let mut rows = rows.collect::<Result<Vec<_>, _>>()?;
        let operation_ids = rows.iter().map(|row| row.0.clone()).collect::<Vec<_>>();
        let mut items_by_operation = query_operation_items_for_ids(&self.conn, &operation_ids)?;
        let mut history = Vec::with_capacity(rows.len());
        for (operation_id, module, account_scope, state, created, updated) in rows.drain(..) {
            history.push(OperationHistoryRecord {
                items: items_by_operation.remove(&operation_id).unwrap_or_default(),
                operation_id,
                module,
                account_scope,
                state,
                created_epoch_seconds: created,
                updated_epoch_seconds: updated,
            });
        }
        Ok(history)
    }

    pub fn operation_history_summaries(
        &self,
        limit: usize,
    ) -> Result<Vec<OperationHistorySummary>, StorageError> {
        query_operation_history_summaries(&self.conn, limit)
    }

    pub fn operation_history_summary(
        &self,
        operation_id: &str,
    ) -> Result<Option<OperationHistorySummary>, StorageError> {
        query_operation_history_summary(&self.conn, operation_id)
    }

    pub fn operation_progress(
        &self,
        operation_id: &str,
    ) -> Result<Option<(usize, usize)>, StorageError> {
        query_operation_progress(&self.conn, operation_id)
    }

    pub fn operation_plan(
        &self,
        operation_id: &str,
    ) -> Result<Option<OperationPlan>, StorageError> {
        let plan_json = self
            .conn
            .query_row(
                "SELECT plan_json FROM operations WHERE id = ?1",
                params![operation_id],
                |row| row.get::<_, String>(0),
            )
            .optional()?;
        plan_json
            .map(|json| serde_json::from_str(&json).map_err(StorageError::from))
            .transpose()
    }

    pub fn operation_history_record(
        &self,
        operation_id: &str,
    ) -> Result<Option<OperationHistoryRecord>, StorageError> {
        query_operation_history_record(&self.conn, operation_id)
    }

    pub fn unfinished_operations(&self) -> Result<Vec<(String, String)>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, state FROM operations
             WHERE state IN ('planned', 'awaiting_approval', 'running', 'interrupted', 'pending_restart')
             ORDER BY created_epoch_seconds",
        )?;
        let rows = stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }
}

pub struct Store {
    conn: Connection,
}

/// Acquire the cleanup/recovery coordination lock for an existing history
/// database. Vault purges hold this lock while reading recovery evidence so a
/// rollback cannot begin between the safety check and deletion.
pub fn lock_cleanup_database(path: &std::path::Path) -> Result<std::fs::File, StorageError> {
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(format!("{}.cleanup.lock", path.display()))
        .map_err(|e| StorageError::CleanupLock(e.to_string()))?;
    file.try_lock()
        .map_err(|e| StorageError::CleanupLock(e.to_string()))?;
    Ok(file)
}

impl Store {
    /// Hold across the entire batch, including external worker calls. The OS
    /// releases the lock on process exit. In-memory stores are connection-local.
    pub fn lock_cleanup(&self) -> Result<Option<std::fs::File>, StorageError> {
        let Some(path) = self.conn.path().filter(|p| !p.is_empty()) else {
            return Ok(None);
        };
        lock_cleanup_database(std::path::Path::new(path)).map(Some)
    }

    pub fn open(path: impl AsRef<std::path::Path>) -> Result<Self, StorageError> {
        if let Some(parent) = path.as_ref().parent() {
            std::fs::create_dir_all(parent).map_err(|error| {
                StorageError::CorruptDatabase(format!("cannot create database directory: {error}"))
            })?;
        }
        let conn = Connection::open(path)?;
        Self::initialize(conn)
    }

    pub fn in_memory() -> Result<Self, StorageError> {
        Self::initialize(Connection::open_in_memory()?)
    }

    fn initialize(conn: Connection) -> Result<Self, StorageError> {
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.pragma_update(None, "busy_timeout", 5000i64)?;
        let integrity: String = conn.query_row("PRAGMA quick_check", [], |row| row.get(0))?;
        if integrity != "ok" {
            return Err(StorageError::CorruptDatabase(integrity));
        }
        conn.pragma_update(None, "journal_mode", "WAL")?;
        let mut store = Self { conn };
        store.migrate()?;
        Ok(store)
    }

    fn migrate(&mut self) -> Result<(), StorageError> {
        self.migrate_inner(false)
    }

    fn migrate_inner(&mut self, inject_failure_before_commit: bool) -> Result<(), StorageError> {
        let version: i64 = self
            .conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))?;
        if version > SCHEMA_VERSION {
            return Err(StorageError::UnsupportedSchema(version));
        }
        if version == SCHEMA_VERSION {
            return Ok(());
        }

        // DDL is deliberately run in one transaction. If the process or machine
        // stops anywhere in the migration, SQLite either commits the full schema
        // or rolls it back; startup must never silently discard history.
        let tx = self.conn.transaction()?;
        if version == 0 {
            tx.execute_batch(
                "CREATE TABLE operations (
                    id TEXT PRIMARY KEY,
                    module TEXT NOT NULL,
                    account_scope TEXT NOT NULL,
                    state TEXT NOT NULL,
                    plan_json TEXT NOT NULL,
                    created_epoch_seconds INTEGER NOT NULL,
                    updated_epoch_seconds INTEGER NOT NULL
                );
                CREATE TABLE journal_entries (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    operation_id TEXT NOT NULL REFERENCES operations(id) ON DELETE CASCADE,
                    transition TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    created_epoch_seconds INTEGER NOT NULL
                );
                CREATE TABLE settings (
                    account_scope TEXT NOT NULL,
                    key TEXT NOT NULL,
                    value_json TEXT NOT NULL,
                    PRIMARY KEY (account_scope, key)
                );
                CREATE INDEX journal_operation_idx
                    ON journal_entries(operation_id, id);",
            )?;
        } else if version == 1 {
            tx.execute_batch(
                "CREATE TABLE settings_v2 (
                    account_scope TEXT NOT NULL,
                    key TEXT NOT NULL,
                    value_json TEXT NOT NULL,
                    PRIMARY KEY (account_scope, key)
                );
                INSERT INTO settings_v2 (account_scope, key, value_json)
                    SELECT 'current_user', key, value_json FROM settings;
                DROP TABLE settings;
                ALTER TABLE settings_v2 RENAME TO settings;",
            )?;
        }
        if version < 3 {
            tx.execute_batch(
                "CREATE TABLE IF NOT EXISTS operation_items (
                    operation_id TEXT NOT NULL REFERENCES operations(id) ON DELETE CASCADE,
                    item_key TEXT NOT NULL,
                    state TEXT NOT NULL,
                    target_json TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    created_epoch_seconds INTEGER NOT NULL,
                    updated_epoch_seconds INTEGER NOT NULL,
                    PRIMARY KEY (operation_id, item_key)
                );
                CREATE INDEX IF NOT EXISTS operation_items_state_idx
                    ON operation_items(operation_id, state);",
            )?;
        }
        if version < 4 {
            // Additive indexes only: newest-first history pages and rollback
            // evidence lookups stay index-backed without rewriting rows.
            let has_operations: i64 = tx.query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'operations'",
                [],
                |row| row.get(0),
            )?;
            if has_operations > 0 {
                tx.execute_batch(
                    "CREATE INDEX IF NOT EXISTS operations_history_idx
                        ON operations(created_epoch_seconds DESC, id DESC);",
                )?;
            }
            let has_journal: i64 = tx.query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'journal_entries'",
                [],
                |row| row.get(0),
            )?;
            if has_journal > 0 {
                tx.execute_batch(
                    "CREATE INDEX IF NOT EXISTS journal_transition_idx
                        ON journal_entries(transition, operation_id, id);",
                )?;
            }
        }
        if inject_failure_before_commit {
            return Err(StorageError::InjectedMigrationFailure);
        }
        tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        tx.commit()?;
        Ok(())
    }

    pub fn record_operation(
        &mut self,
        plan: &OperationPlan,
        state: OperationState,
        now_epoch_seconds: u64,
    ) -> Result<(), StorageError> {
        let tx = self.conn.transaction()?;
        let plan_json = serde_json::to_string(plan)?;
        let now = i64::try_from(now_epoch_seconds).unwrap_or(i64::MAX);
        tx.execute(
            "INSERT INTO operations (
                id, module, account_scope, state, plan_json,
                created_epoch_seconds, updated_epoch_seconds
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)",
            params![
                plan.id,
                format!("{:?}", plan.module),
                format!("{:?}", plan.account_scope),
                state.as_str(),
                plan_json,
                now,
            ],
        )?;
        tx.execute(
            "INSERT INTO journal_entries (operation_id, transition, payload_json, created_epoch_seconds)
             VALUES (?1, ?2, ?3, ?4)",
            params![plan.id, state.as_str(), plan_json, now],
        )?;
        {
            let mut stmt = tx.prepare(
                "INSERT INTO operation_items (
                    operation_id, item_key, state, target_json, payload_json,
                    created_epoch_seconds, updated_epoch_seconds
                ) VALUES (?1, ?2, 'pending', ?3, ?3, ?4, ?4)",
            )?;
            for target in &plan.targets {
                let target_json = serde_json::to_string(target)?;
                let item_key = stable_hex_digest(target_json.as_bytes());
                stmt.execute(params![plan.id, item_key, target_json, now])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn operation_plan(
        &self,
        operation_id: &str,
    ) -> Result<Option<OperationPlan>, StorageError> {
        let plan_json = self
            .conn
            .query_row(
                "SELECT plan_json FROM operations WHERE id = ?1",
                params![operation_id],
                |row| row.get::<_, String>(0),
            )
            .optional()?;
        plan_json
            .map(|json| serde_json::from_str(&json).map_err(StorageError::Json))
            .transpose()
    }

    pub fn operation_journal_entries(
        &self,
        operation_id: &str,
    ) -> Result<Vec<OperationJournalEntryRecord>, StorageError> {
        query_operation_journal_entries(&self.conn, operation_id)
    }

    /// Fetch only the newest journal payload for one transition, avoiding
    /// materializing every row's payload when a resume needs one evidence row.
    pub fn latest_operation_evidence(
        &self,
        operation_id: &str,
        transition: &str,
    ) -> Result<Option<String>, StorageError> {
        let payload = self
            .conn
            .query_row(
                "SELECT payload_json FROM journal_entries
                 WHERE operation_id = ?1 AND transition = ?2
                 ORDER BY rowid DESC LIMIT 1",
                params![operation_id, transition],
                |row| row.get::<_, String>(0),
            )
            .optional()?;
        Ok(payload)
    }

    pub fn operation_history_record(
        &self,
        operation_id: &str,
    ) -> Result<Option<OperationHistoryRecord>, StorageError> {
        query_operation_history_record(&self.conn, operation_id)
    }

    pub fn record_operation_evidence(
        &mut self,
        operation_id: &str,
        evidence_kind: &str,
        payload: &serde_json::Value,
        now_epoch_seconds: u64,
    ) -> Result<(), StorageError> {
        let tx = self.conn.transaction()?;
        let exists = tx
            .query_row(
                "SELECT 1 FROM operations WHERE id = ?1",
                params![operation_id],
                |_| Ok(()),
            )
            .optional()?;
        if exists.is_none() {
            return Err(StorageError::Sqlite(rusqlite::Error::QueryReturnedNoRows));
        }
        tx.execute(
            "INSERT INTO journal_entries (operation_id, transition, payload_json, created_epoch_seconds)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                operation_id,
                format!("evidence:{evidence_kind}"),
                serde_json::to_string(payload)?,
                i64::try_from(now_epoch_seconds).unwrap_or(i64::MAX),
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn update_operation_state(
        &mut self,
        operation_id: &str,
        state: OperationState,
        payload: &serde_json::Value,
        now_epoch_seconds: u64,
    ) -> Result<(), StorageError> {
        self.transition_operation(operation_id, None, state, payload, now_epoch_seconds)
    }

    /// Compare and transition in the same transaction so two recovery clients
    /// cannot both claim the same interrupted operation.
    pub fn transition_operation(
        &mut self,
        operation_id: &str,
        expected: Option<(&str, u64)>,
        state: OperationState,
        payload: &serde_json::Value,
        now_epoch_seconds: u64,
    ) -> Result<(), StorageError> {
        let tx = self.conn.transaction()?;
        let changed = tx.execute(
            "UPDATE operations SET state = ?2, updated_epoch_seconds = ?3 WHERE id = ?1
             AND (?4 IS NULL OR (state = ?4 AND ?5 = (
                 SELECT count(*) FROM journal_entries WHERE operation_id = ?1
             )))",
            params![
                operation_id,
                state.as_str(),
                i64::try_from(now_epoch_seconds).unwrap_or(i64::MAX),
                expected.map(|(state, _)| state),
                expected.map(|(_, length)| length as i64),
            ],
        )?;
        if changed == 0 {
            return Err(StorageError::Sqlite(rusqlite::Error::QueryReturnedNoRows));
        }
        tx.execute(
            "INSERT INTO journal_entries (operation_id, transition, payload_json, created_epoch_seconds)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                operation_id,
                state.as_str(),
                serde_json::to_string(payload)?,
                i64::try_from(now_epoch_seconds).unwrap_or(i64::MAX),
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn record_item_checkpoint(
        &mut self,
        operation_id: &str,
        target: &CleanupTarget,
        state: OperationItemState,
        payload: &serde_json::Value,
        now_epoch_seconds: u64,
    ) -> Result<(), StorageError> {
        self.record_item_checkpoint_inner(
            operation_id,
            target,
            state,
            payload,
            now_epoch_seconds,
            false,
        )
    }

    fn record_item_checkpoint_inner(
        &mut self,
        operation_id: &str,
        target: &CleanupTarget,
        state: OperationItemState,
        payload: &serde_json::Value,
        now_epoch_seconds: u64,
        inject_failure_before_commit: bool,
    ) -> Result<(), StorageError> {
        let target_json = serde_json::to_string(target)?;
        let item_key = stable_hex_digest(target_json.as_bytes());
        let payload_json = serde_json::to_string(payload)?;
        let journal_payload = format!(
            "{{\"item_key\":{},\"payload\":{},\"target\":{}}}",
            serde_json::to_string(&item_key)?,
            payload_json,
            target_json,
        );
        let now = i64::try_from(now_epoch_seconds).unwrap_or(i64::MAX);
        let tx = self.conn.transaction()?;
        let changed = tx.execute(
            "UPDATE operation_items
             SET state = ?3, payload_json = ?4, updated_epoch_seconds = ?5
             WHERE operation_id = ?1 AND item_key = ?2",
            params![operation_id, item_key, state.as_str(), payload_json, now],
        )?;
        if changed == 0 {
            return Err(StorageError::Sqlite(rusqlite::Error::QueryReturnedNoRows));
        }
        tx.execute(
            "INSERT INTO journal_entries (operation_id, transition, payload_json, created_epoch_seconds)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                operation_id,
                format!("item:{}", state.as_str()),
                journal_payload,
                now,
            ],
        )?;
        if inject_failure_before_commit {
            return Err(StorageError::InjectedCheckpointFailure);
        }
        tx.commit()?;
        Ok(())
    }

    /// Startup reconciliation only needs in-progress items and never reads
    /// their payloads; avoid loading pending/terminal rows or payload text.
    pub fn in_progress_items(
        &self,
        operation_id: &str,
    ) -> Result<Vec<OperationItemRecord>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT item_key, state, target_json, updated_epoch_seconds
             FROM operation_items
             WHERE operation_id = ?1 AND state = 'in_progress'
             ORDER BY item_key",
        )?;
        let rows = stmt.query_map(params![operation_id], |row| {
            Ok(OperationItemRecord {
                item_key: row.get(0)?,
                state: row.get(1)?,
                target_json: row.get(2)?,
                payload_json: String::new(),
                updated_epoch_seconds: row.get::<_, i64>(3)?.max(0) as u64,
            })
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    pub fn resumable_items(
        &self,
        operation_id: &str,
    ) -> Result<Vec<OperationItemRecord>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT item_key, state, target_json, payload_json, updated_epoch_seconds
             FROM operation_items
             WHERE operation_id = ?1
               AND state IN ('pending', 'in_progress', 'interrupted', 'pending_restart')
             ORDER BY item_key",
        )?;
        let rows = stmt.query_map(params![operation_id], |row| {
            Ok(OperationItemRecord {
                item_key: row.get(0)?,
                state: row.get(1)?,
                target_json: row.get(2)?,
                payload_json: row.get(3)?,
                updated_epoch_seconds: row.get::<_, i64>(4)?.max(0) as u64,
            })
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    pub fn set_setting(
        &mut self,
        account_scope: &str,
        key: &str,
        value: &serde_json::Value,
    ) -> Result<(), StorageError> {
        self.conn.execute(
            "INSERT INTO settings (account_scope, key, value_json) VALUES (?1, ?2, ?3)
             ON CONFLICT(account_scope, key) DO UPDATE SET value_json = excluded.value_json",
            params![account_scope, key, serde_json::to_string(value)?],
        )?;
        Ok(())
    }

    pub fn setting(
        &self,
        account_scope: &str,
        key: &str,
    ) -> Result<Option<serde_json::Value>, StorageError> {
        let result = self.conn.query_row(
            "SELECT value_json FROM settings WHERE account_scope = ?1 AND key = ?2",
            params![account_scope, key],
            |row| row.get::<_, String>(0),
        );
        match result {
            Ok(value) => Ok(Some(serde_json::from_str(&value)?)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    pub fn journal_len(&self, operation_id: &str) -> Result<u64, StorageError> {
        let count = self.conn.query_row(
            "SELECT COUNT(*) FROM journal_entries WHERE operation_id = ?1",
            params![operation_id],
            |row| row.get::<_, i64>(0),
        )?;
        Ok(u64::try_from(count).unwrap_or(0))
    }

    pub fn all_operation_items(
        &self,
        operation_id: &str,
    ) -> Result<Vec<OperationItemRecord>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT item_key, state, target_json, payload_json, updated_epoch_seconds
             FROM operation_items
             WHERE operation_id = ?1
             ORDER BY item_key",
        )?;
        let rows = stmt.query_map(params![operation_id], |row| {
            Ok(OperationItemRecord {
                item_key: row.get(0)?,
                state: row.get(1)?,
                target_json: row.get(2)?,
                payload_json: row.get(3)?,
                updated_epoch_seconds: row.get::<_, i64>(4)?.max(0) as u64,
            })
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    pub fn operation_history(
        &self,
        limit: usize,
    ) -> Result<Vec<OperationHistoryRecord>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, module, account_scope, state, created_epoch_seconds, updated_epoch_seconds
             FROM operations
             ORDER BY created_epoch_seconds DESC, id DESC
             LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![i64::try_from(limit).unwrap_or(i64::MAX)], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, i64>(4)?.max(0) as u64,
                row.get::<_, i64>(5)?.max(0) as u64,
            ))
        })?;
        let mut rows = rows.collect::<Result<Vec<_>, _>>()?;
        let operation_ids = rows.iter().map(|row| row.0.clone()).collect::<Vec<_>>();
        let mut items_by_operation = query_operation_items_for_ids(&self.conn, &operation_ids)?;
        let mut history = Vec::with_capacity(rows.len());
        for (operation_id, module, account_scope, state, created, updated) in rows.drain(..) {
            history.push(OperationHistoryRecord {
                items: items_by_operation.remove(&operation_id).unwrap_or_default(),
                operation_id,
                module,
                account_scope,
                state,
                created_epoch_seconds: created,
                updated_epoch_seconds: updated,
            });
        }
        Ok(history)
    }

    pub fn operation_history_summaries(
        &self,
        limit: usize,
    ) -> Result<Vec<OperationHistorySummary>, StorageError> {
        query_operation_history_summaries(&self.conn, limit)
    }

    pub fn operation_history_summary(
        &self,
        operation_id: &str,
    ) -> Result<Option<OperationHistorySummary>, StorageError> {
        query_operation_history_summary(&self.conn, operation_id)
    }

    pub fn operation_progress(
        &self,
        operation_id: &str,
    ) -> Result<Option<(usize, usize)>, StorageError> {
        query_operation_progress(&self.conn, operation_id)
    }

    pub fn operation_state(&self, operation_id: &str) -> Result<Option<String>, StorageError> {
        self.conn
            .query_row(
                "SELECT state FROM operations WHERE id = ?1",
                params![operation_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(StorageError::from)
    }

    pub fn purge_operation_history_older_than(
        &mut self,
        cutoff_epoch_seconds: u64,
    ) -> Result<OperationRetentionReport, StorageError> {
        // Coordinate with rollback/resume mutation so unresolved evidence
        // cannot be classified while a rollback is starting.
        let _cleanup_guard = self.lock_cleanup()?;
        let cutoff = i64::try_from(cutoff_epoch_seconds).unwrap_or(i64::MAX);
        let tx = self.conn.transaction()?;
        let mut stmt = tx.prepare(
            "SELECT id, state FROM operations
             WHERE updated_epoch_seconds < ?1
             ORDER BY updated_epoch_seconds, id",
        )?;
        let rows = stmt.query_map(params![cutoff], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        let rows = rows.collect::<Result<Vec<_>, _>>()?;
        drop(stmt);
        let mut report = OperationRetentionReport {
            purged_operation_ids: Vec::new(),
            retained_unfinished_operation_ids: Vec::new(),
            retained_rollback_evidence_operation_ids: Vec::new(),
        };
        let mut purge_ids = Vec::new();
        for (operation_id, state) in rows {
            if !matches!(state.as_str(), "completed" | "failed" | "cancelled") {
                report.retained_unfinished_operation_ids.push(operation_id);
                continue;
            }
            if operation_has_unresolved_rollback_evidence(&tx, &operation_id)? {
                report
                    .retained_rollback_evidence_operation_ids
                    .push(operation_id);
                continue;
            }
            purge_ids.push(operation_id);
        }
        // Set-based cleanup in bounded chunks so large history pages stay
        // within SQLite's bind parameter limit.
        for chunk in purge_ids.chunks(500) {
            let placeholders = std::iter::repeat_n("?", chunk.len())
                .collect::<Vec<_>>()
                .join(", ");
            let sql = format!("DELETE FROM operations WHERE id IN ({placeholders})");
            let params = rusqlite::params_from_iter(chunk.iter());
            tx.execute(&sql, params)?;
        }
        report.purged_operation_ids = purge_ids;
        tx.commit()?;
        Ok(report)
    }

    pub fn unfinished_operations(&self) -> Result<Vec<(String, String)>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, state FROM operations
             WHERE state IN ('planned', 'awaiting_approval', 'running', 'interrupted', 'pending_restart')
             ORDER BY created_epoch_seconds",
        )?;
        let rows = stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wcleaner_core::{AccountScope, CleanupTarget, Module, ScanIntensity};

    fn plan(id: &str) -> OperationPlan {
        OperationPlan {
            id: id.into(),
            module: Module::DesktopUninstall,
            account_scope: AccountScope::CurrentUser,
            scan_intensity: Some(ScanIntensity::Safe),
            targets: vec![CleanupTarget::File {
                path: r"C:\Program Files\Fixture\file.dll".into(),
            }],
            requested_by_sid: "S-1-5-user".into(),
            created_epoch_seconds: 1,
        }
    }

    #[test]
    fn migration_is_repeatable_in_memory() {
        Store::in_memory().unwrap();
    }

    #[test]
    fn read_only_store_reads_snapshots_and_never_creates_missing_database() {
        let temp = tempfile::tempdir().unwrap();
        let missing = temp.path().join("missing.db");
        assert!(ReadOnlyStore::open_existing(&missing).is_err());
        assert!(!missing.exists());

        let path = temp.path().join("wcleaner.db");
        {
            let mut store = Store::open(&path).unwrap();
            store
                .record_operation(&plan("op-readonly"), OperationState::Running, 2)
                .unwrap();
        }
        let readonly = ReadOnlyStore::open_existing(&path).unwrap();
        assert_eq!(
            readonly.unfinished_operations().unwrap(),
            vec![("op-readonly".to_string(), "running".to_string())]
        );
        let history = readonly.operation_history(10).unwrap();
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].operation_id, "op-readonly");
        assert_eq!(history[0].items.len(), 1);
        let exact = readonly
            .operation_history_record("op-readonly")
            .unwrap()
            .unwrap();
        assert_eq!(exact.operation_id, "op-readonly");
        assert_eq!(exact.items.len(), 1);
        assert!(
            readonly
                .operation_history_record("missing")
                .unwrap()
                .is_none()
        );
        let exact_plan = readonly.operation_plan("op-readonly").unwrap().unwrap();
        assert_eq!(exact_plan.id, "op-readonly");
        assert!(readonly.operation_plan("missing").unwrap().is_none());
    }

    #[test]
    fn read_only_store_rejects_unsupported_schema_without_migrating() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("future.db");
        {
            let conn = rusqlite::Connection::open(&path).unwrap();
            conn.pragma_update(None, "user_version", SCHEMA_VERSION + 1)
                .unwrap();
        }
        assert!(matches!(
            ReadOnlyStore::open_existing(&path),
            Err(StorageError::UnsupportedSchema(version)) if version == SCHEMA_VERSION + 1
        ));
        let conn = rusqlite::Connection::open(&path).unwrap();
        let version: i64 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, SCHEMA_VERSION + 1);
    }

    #[test]
    fn unfinished_operations_survive_reopen() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("wcleaner.db");
        {
            let mut store = Store::open(&path).unwrap();
            store
                .record_operation(&plan("op-1"), OperationState::Running, 2)
                .unwrap();
        }
        let store = Store::open(&path).unwrap();
        assert_eq!(
            store.unfinished_operations().unwrap(),
            vec![("op-1".to_string(), "running".to_string())]
        );
    }

    #[test]
    fn first_run_creates_parent_directories() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("nested").join("state").join("wcleaner.db");
        Store::open(&path).unwrap();
        assert!(path.exists());
    }

    #[test]
    fn settings_are_scoped_by_account() {
        let mut store = Store::in_memory().unwrap();
        store
            .set_setting("S-1-user", "theme", &serde_json::json!("dark"))
            .unwrap();
        store
            .set_setting("S-2-user", "theme", &serde_json::json!("light"))
            .unwrap();
        assert_eq!(
            store.setting("S-1-user", "theme").unwrap(),
            Some(serde_json::json!("dark"))
        );
        assert_eq!(
            store.setting("S-2-user", "theme").unwrap(),
            Some(serde_json::json!("light"))
        );
    }

    #[test]
    fn corrupt_database_fails_closed_and_is_not_recreated() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("wcleaner.db");
        std::fs::write(&path, b"not a sqlite database").unwrap();
        assert!(Store::open(&path).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"not a sqlite database");
    }

    #[test]
    fn readers_observe_committed_history_without_loss() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("wcleaner.db");
        let mut writer = Store::open(&path).unwrap();
        writer
            .record_operation(&plan("op-1"), OperationState::Running, 2)
            .unwrap();
        let reader_one = Store::open(&path).unwrap();
        let reader_two = Store::open(&path).unwrap();
        assert_eq!(reader_one.journal_len("op-1").unwrap(), 1);
        writer
            .update_operation_state(
                "op-1",
                OperationState::Interrupted,
                &serde_json::json!({"reason":"test"}),
                3,
            )
            .unwrap();
        assert_eq!(reader_two.journal_len("op-1").unwrap(), 2);
        assert_eq!(writer.journal_len("op-1").unwrap(), 2);
    }

    #[test]
    fn interrupted_migration_rolls_back_and_can_restart() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("wcleaner.db");
        let conn = rusqlite::Connection::open(&path).unwrap();
        let mut store = Store { conn };
        assert!(matches!(
            store.migrate_inner(true),
            Err(StorageError::InjectedMigrationFailure)
        ));
        let version: i64 = store
            .conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, 0);
        store.migrate_inner(false).unwrap();
        store
            .record_operation(&plan("op-1"), OperationState::Running, 2)
            .unwrap();
        assert_eq!(store.journal_len("op-1").unwrap(), 1);
    }

    #[test]
    fn offline_startup_uses_only_the_local_database() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("offline.db");
        let mut store = Store::open(&path).unwrap();
        store
            .record_operation(&plan("offline-op"), OperationState::Planned, 2)
            .unwrap();
        assert_eq!(store.journal_len("offline-op").unwrap(), 1);
    }

    #[test]
    fn v1_settings_migrate_to_account_scope_without_loss() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("wcleaner.db");
        {
            let conn = rusqlite::Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE settings (key TEXT PRIMARY KEY, value_json TEXT NOT NULL);
                 INSERT INTO settings VALUES ('theme', '\"dark\"');
                 PRAGMA user_version = 1;",
            )
            .unwrap();
        }
        let store = Store::open(&path).unwrap();
        assert_eq!(
            store.setting("current_user", "theme").unwrap(),
            Some(serde_json::json!("dark"))
        );
    }

    #[test]
    fn operation_records_planned_items_and_restart_resume_state() {
        let mut store = Store::in_memory().unwrap();
        store
            .record_operation(&plan("op-items"), OperationState::Running, 2)
            .unwrap();
        let items = store.resumable_items("op-items").unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].state, "pending");
        let target: CleanupTarget = serde_json::from_str(&items[0].target_json).unwrap();
        assert!(matches!(target, CleanupTarget::File { .. }));
    }

    #[test]
    fn checkpoint_crash_rolls_back_without_double_execution_state() {
        let mut store = Store::in_memory().unwrap();
        let plan = plan("op-crash");
        store
            .record_operation(&plan, OperationState::Running, 2)
            .unwrap();
        assert!(matches!(
            store.record_item_checkpoint_inner(
                "op-crash",
                &plan.targets[0],
                OperationItemState::Completed,
                &serde_json::json!({"result":"would-be-complete"}),
                3,
                true,
            ),
            Err(StorageError::InjectedCheckpointFailure)
        ));
        let items = store.resumable_items("op-crash").unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].state, "pending");
        assert_eq!(store.journal_len("op-crash").unwrap(), 1);
    }

    #[test]
    fn committed_checkpoint_is_not_resumable_and_survives_restart() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("wcleaner.db");
        let plan = plan("op-complete");
        {
            let mut store = Store::open(&path).unwrap();
            store
                .record_operation(&plan, OperationState::Running, 2)
                .unwrap();
            store
                .record_item_checkpoint(
                    "op-complete",
                    &plan.targets[0],
                    OperationItemState::Completed,
                    &serde_json::json!({"result":"complete"}),
                    3,
                )
                .unwrap();
        }
        let store = Store::open(&path).unwrap();
        assert!(store.resumable_items("op-complete").unwrap().is_empty());
        assert_eq!(store.journal_len("op-complete").unwrap(), 2);
    }

    #[test]
    fn history_includes_item_states_after_restart() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("history.db");
        let mut plan = plan("op-history");
        plan.targets.push(CleanupTarget::File {
            path: r"C:\Program Files\Fixture\pending.dll".into(),
        });
        {
            let mut store = Store::open(&path).unwrap();
            store
                .record_operation(&plan, OperationState::Running, 2)
                .unwrap();
            store
                .record_item_checkpoint(
                    "op-history",
                    &plan.targets[0],
                    OperationItemState::Failed,
                    &serde_json::json!({"error":"fixture failure"}),
                    3,
                )
                .unwrap();
        }
        let store = Store::open(&path).unwrap();
        let history = store.operation_history(10).unwrap();
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].operation_id, "op-history");
        assert_eq!(history[0].items.len(), 2);
        assert_eq!(history[0].items[0].state, "failed");
        assert!(history[0].items[0].payload_json.contains("fixture failure"));
        assert_eq!(history[0].items[1].state, "pending");
    }

    #[test]
    fn history_retention_purges_only_terminal_operations() {
        let mut store = Store::in_memory().unwrap();
        store
            .record_operation(&plan("op-old-complete"), OperationState::Running, 10)
            .unwrap();
        store
            .update_operation_state(
                "op-old-complete",
                OperationState::Completed,
                &serde_json::json!({}),
                20,
            )
            .unwrap();
        store
            .record_operation(&plan("op-old-running"), OperationState::Running, 10)
            .unwrap();
        store
            .record_operation(&plan("op-new-failed"), OperationState::Running, 100)
            .unwrap();
        store
            .update_operation_state(
                "op-new-failed",
                OperationState::Failed,
                &serde_json::json!({}),
                110,
            )
            .unwrap();
        let report = store.purge_operation_history_older_than(50).unwrap();
        assert_eq!(report.purged_operation_ids, vec!["op-old-complete"]);
        assert_eq!(
            report.retained_unfinished_operation_ids,
            vec!["op-old-running"]
        );
        let history = store.operation_history(10).unwrap();
        assert_eq!(history.len(), 2);
        assert!(
            history
                .iter()
                .any(|operation| operation.operation_id == "op-old-running")
        );
        assert!(
            history
                .iter()
                .any(|operation| operation.operation_id == "op-new-failed")
        );
        assert_eq!(store.journal_len("op-old-complete").unwrap(), 0);
    }

    #[test]
    fn state_transition_is_journaled() {
        let mut store = Store::in_memory().unwrap();
        store
            .record_operation(&plan("op-1"), OperationState::Running, 2)
            .unwrap();
        store
            .update_operation_state(
                "op-1",
                OperationState::Interrupted,
                &serde_json::json!({}),
                3,
            )
            .unwrap();
        assert_eq!(
            store.unfinished_operations().unwrap(),
            vec![("op-1".to_string(), "interrupted".to_string())]
        );
    }

    fn rollback_evidence_payload(
        operation_id: &str,
        backup_id: &str,
        event: &str,
        at: u64,
    ) -> serde_json::Value {
        serde_json::json!({
            "format_version": 1,
            "event": event,
            "operation_id": operation_id,
            "backup_id": backup_id,
            "backup_kind": "file",
            "detail": null,
            "created_epoch_seconds": at
        })
    }

    #[test]
    fn v3_database_migrates_additively_to_v4_indexes() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("wcleaner.db");
        {
            let conn = rusqlite::Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE operations (
                    id TEXT PRIMARY KEY,
                    module TEXT NOT NULL,
                    account_scope TEXT NOT NULL,
                    state TEXT NOT NULL,
                    plan_json TEXT NOT NULL,
                    created_epoch_seconds INTEGER NOT NULL,
                    updated_epoch_seconds INTEGER NOT NULL
                );
                CREATE TABLE journal_entries (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    operation_id TEXT NOT NULL REFERENCES operations(id) ON DELETE CASCADE,
                    transition TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    created_epoch_seconds INTEGER NOT NULL
                );
                CREATE TABLE settings (
                    account_scope TEXT NOT NULL,
                    key TEXT NOT NULL,
                    value_json TEXT NOT NULL,
                    PRIMARY KEY (account_scope, key)
                );
                CREATE TABLE operation_items (
                    operation_id TEXT NOT NULL REFERENCES operations(id) ON DELETE CASCADE,
                    item_key TEXT NOT NULL,
                    state TEXT NOT NULL,
                    target_json TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    created_epoch_seconds INTEGER NOT NULL,
                    updated_epoch_seconds INTEGER NOT NULL,
                    PRIMARY KEY (operation_id, item_key)
                );
                INSERT INTO operations VALUES (
                    'op-v3', 'DesktopUninstall', 'CurrentUser', 'completed', '{}', 10, 20
                );
                PRAGMA user_version = 3;",
            )
            .unwrap();
        }
        let store = Store::open(&path).unwrap();
        assert_eq!(
            store.operation_state("op-v3").unwrap(),
            Some("completed".to_string())
        );
        let conn = rusqlite::Connection::open(&path).unwrap();
        let version: i64 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, SCHEMA_VERSION);
        let indexes: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master
                 WHERE type = 'index'
                   AND name IN ('operations_history_idx', 'journal_transition_idx')",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(indexes, 2);
        drop(conn);
        ReadOnlyStore::open_existing(&path).unwrap();
    }

    #[test]
    fn operation_progress_and_summaries_are_page_first_and_exact() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("summary.db");
        let mut many = plan("op-many");
        for index in 0..11 {
            many.targets.push(CleanupTarget::File {
                path: format!(r"C:\Program Files\Fixture\extra-{index}.dll"),
            });
        }
        let empty = plan("op-empty");
        let mut empty = empty;
        empty.targets.clear();
        {
            let mut store = Store::open(&path).unwrap();
            store
                .record_operation(&many, OperationState::Running, 10)
                .unwrap();
            store
                .record_operation(&empty, OperationState::Running, 10)
                .unwrap();
            store
                .record_item_checkpoint(
                    "op-many",
                    &many.targets[0],
                    OperationItemState::Completed,
                    &serde_json::json!({"result":"done"}),
                    11,
                )
                .unwrap();
            store
                .record_item_checkpoint(
                    "op-many",
                    &many.targets[1],
                    OperationItemState::Skipped,
                    &serde_json::json!({"result":"skipped"}),
                    12,
                )
                .unwrap();
            store
                .record_item_checkpoint(
                    "op-many",
                    &many.targets[2],
                    OperationItemState::Failed,
                    &serde_json::json!({"error":"failed"}),
                    13,
                )
                .unwrap();
            for index in 3..10 {
                store
                    .record_operation(
                        &plan(&format!("op-{index:02}")),
                        OperationState::Running,
                        10,
                    )
                    .unwrap();
            }
            store
                .update_operation_state(
                    "op-many",
                    OperationState::Running,
                    &serde_json::json!({"progress":true}),
                    14,
                )
                .unwrap();
        }
        let readonly = ReadOnlyStore::open_existing(&path).unwrap();
        assert_eq!(
            readonly.operation_progress("op-many").unwrap(),
            Some((3, 12))
        );
        assert_eq!(
            readonly.operation_progress("op-empty").unwrap(),
            Some((0, 0))
        );
        assert_eq!(readonly.operation_progress("missing").unwrap(), None);
        // An operation older than the newest page is still addressable exactly.
        assert_eq!(readonly.operation_progress("op-03").unwrap(), Some((0, 1)));

        let summaries = readonly.operation_history_summaries(20).unwrap();
        let history = readonly.operation_history(20).unwrap();
        assert_eq!(summaries.len(), history.len());
        assert_eq!(
            summaries
                .iter()
                .map(|summary| &summary.operation_id)
                .collect::<Vec<_>>(),
            history
                .iter()
                .map(|record| &record.operation_id)
                .collect::<Vec<_>>()
        );
        let many_summary = summaries
            .iter()
            .find(|summary| summary.operation_id == "op-many")
            .unwrap();
        assert_eq!(many_summary.total_items, 12);
        assert_eq!(many_summary.terminal_items, 3);
        assert_eq!(many_summary.item_state_counts.get("completed"), Some(&1));
        assert_eq!(many_summary.item_state_counts.get("skipped"), Some(&1));
        assert_eq!(many_summary.item_state_counts.get("failed"), Some(&1));
        assert_eq!(many_summary.item_state_counts.get("pending"), Some(&9));
        assert_eq!(
            many_summary.preview_items.len(),
            HISTORY_SUMMARY_PREVIEW_ITEMS
        );
        let empty_summary = summaries
            .iter()
            .find(|summary| summary.operation_id == "op-empty")
            .unwrap();
        assert_eq!(empty_summary.total_items, 0);
        assert_eq!(empty_summary.terminal_items, 0);
        assert!(empty_summary.preview_items.is_empty());
        // Equal timestamps sort by id DESC on both paths.
        let tied: Vec<_> = summaries
            .iter()
            .filter(|summary| summary.created_epoch_seconds == 10)
            .map(|summary| summary.operation_id.as_str())
            .collect();
        assert_eq!(tied.first(), Some(&"op-many"));
        assert_eq!(tied.last(), Some(&"op-03"));
        let exact = readonly
            .operation_history_summary("op-many")
            .unwrap()
            .unwrap();
        assert_eq!(exact, *many_summary);
        assert!(
            readonly
                .operation_history_summary("missing")
                .unwrap()
                .is_none()
        );
        let limited = readonly.operation_history_summaries(1).unwrap();
        assert_eq!(limited.len(), 1);
        assert_eq!(limited[0].operation_id, "op-many");
    }

    #[test]
    fn history_retention_retains_unresolved_rollback_evidence_fail_closed() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("retention.db");
        {
            let mut store = Store::open(&path).unwrap();
            for (id, state) in [
                ("op-unresolved", OperationState::Completed),
                ("op-multi-unresolved", OperationState::Completed),
                ("op-resolved", OperationState::Completed),
                ("op-malformed", OperationState::Completed),
                ("op-unrelated", OperationState::Completed),
            ] {
                store
                    .record_operation(&plan(id), OperationState::Running, 10)
                    .unwrap();
                store
                    .update_operation_state(id, state, &serde_json::json!({}), 20)
                    .unwrap();
            }
            store
                .record_operation(&plan("op-running"), OperationState::Running, 10)
                .unwrap();
            store
                .record_operation_evidence(
                    "op-unresolved",
                    "backup-rollback",
                    &rollback_evidence_payload("op-unresolved", "backup-a", "started", 30),
                    30,
                )
                .unwrap();
            store
                .record_operation_evidence(
                    "op-unresolved",
                    "backup-rollback",
                    &rollback_evidence_payload("op-unresolved", "backup-a", "failed", 40),
                    40,
                )
                .unwrap();
            store
                .record_operation_evidence(
                    "op-multi-unresolved",
                    "backup-rollback",
                    &rollback_evidence_payload("op-multi-unresolved", "backup-a", "started", 30),
                    30,
                )
                .unwrap();
            store
                .record_operation_evidence(
                    "op-multi-unresolved",
                    "backup-rollback",
                    &rollback_evidence_payload("op-multi-unresolved", "backup-b", "completed", 40),
                    40,
                )
                .unwrap();
            store
                .record_operation_evidence(
                    "op-resolved",
                    "backup-rollback",
                    &rollback_evidence_payload("op-resolved", "backup-a", "started", 30),
                    30,
                )
                .unwrap();
            store
                .record_operation_evidence(
                    "op-resolved",
                    "backup-rollback",
                    &rollback_evidence_payload("op-resolved", "backup-a", "completed", 40),
                    40,
                )
                .unwrap();
            store
                .conn
                .execute(
                    "INSERT INTO journal_entries (operation_id, transition, payload_json, created_epoch_seconds)
                     VALUES (?1, ?2, ?3, ?4)",
                    params![
                        "op-malformed",
                        ROLLBACK_EVIDENCE_TRANSITION,
                        "not-json",
                        30
                    ],
                )
                .unwrap();
            let report = store.purge_operation_history_older_than(100).unwrap();
            assert_eq!(
                report.purged_operation_ids,
                vec!["op-resolved".to_string(), "op-unrelated".to_string()]
            );
            assert_eq!(
                report.retained_unfinished_operation_ids,
                vec!["op-running".to_string()]
            );
            assert_eq!(
                report.retained_rollback_evidence_operation_ids,
                vec![
                    "op-malformed".to_string(),
                    "op-multi-unresolved".to_string(),
                    "op-unresolved".to_string()
                ]
            );
        }
        let store = Store::open(&path).unwrap();
        assert!(store.journal_len("op-unresolved").unwrap() > 0);
        assert!(store.journal_len("op-malformed").unwrap() > 0);
        assert!(store.journal_len("op-multi-unresolved").unwrap() > 0);
        assert_eq!(store.journal_len("op-resolved").unwrap(), 0);
        assert_eq!(store.journal_len("op-unrelated").unwrap(), 0);
        assert!(store.operation_state("op-unresolved").unwrap().is_some());
    }
}
