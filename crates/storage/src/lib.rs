use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use wcleaner_core::OperationPlan;

const SCHEMA_VERSION: i64 = 2;

#[derive(Debug, Error)]
pub enum StorageError {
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
