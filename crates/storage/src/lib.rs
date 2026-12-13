use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use wcleaner_core::OperationPlan;

const SCHEMA_VERSION: i64 = 1;

#[derive(Debug, Error)]
pub enum StorageError {
    #[error(transparent)]
    Sqlite(#[from] rusqlite::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error("unsupported database schema version {0}")]
    UnsupportedSchema(i64),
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

pub struct Store {
    conn: Connection,
}

impl Store {
    pub fn open(path: impl AsRef<std::path::Path>) -> Result<Self, StorageError> {
        let conn = Connection::open(path)?;
        Self::initialize(conn)
    }

    pub fn in_memory() -> Result<Self, StorageError> {
        Self::initialize(Connection::open_in_memory()?)
    }

    fn initialize(conn: Connection) -> Result<Self, StorageError> {
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        let mut store = Self { conn };
        store.migrate()?;
        Ok(store)
    }

    fn migrate(&mut self) -> Result<(), StorageError> {
        let version: i64 = self
            .conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))?;
        if version > SCHEMA_VERSION {
            return Err(StorageError::UnsupportedSchema(version));
        }
        if version == SCHEMA_VERSION {
            return Ok(());
        }

        let tx = self.conn.transaction()?;
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS operations (
                id TEXT PRIMARY KEY,
                module TEXT NOT NULL,
                account_scope TEXT NOT NULL,
                state TEXT NOT NULL,
                plan_json TEXT NOT NULL,
                created_epoch_seconds INTEGER NOT NULL,
                updated_epoch_seconds INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS journal_entries (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                operation_id TEXT NOT NULL REFERENCES operations(id) ON DELETE CASCADE,
                transition TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                created_epoch_seconds INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value_json TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS journal_operation_idx
                ON journal_entries(operation_id, id);",
        )?;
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
                serde_json::to_string(plan)?,
                i64::try_from(now_epoch_seconds).unwrap_or(i64::MAX),
            ],
        )?;
        tx.execute(
            "INSERT INTO journal_entries (operation_id, transition, payload_json, created_epoch_seconds)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                plan.id,
                state.as_str(),
                serde_json::to_string(plan)?,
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
        let tx = self.conn.transaction()?;
        let changed = tx.execute(
            "UPDATE operations SET state = ?2, updated_epoch_seconds = ?3 WHERE id = ?1",
            params![
                operation_id,
                state.as_str(),
                i64::try_from(now_epoch_seconds).unwrap_or(i64::MAX),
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
}
