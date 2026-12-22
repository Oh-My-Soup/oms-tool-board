//! SQL schema of the issue database, opening and migration.

use std::path::Path;

use rusqlite::{Connection, Transaction};

use crate::beads::error::BeadsError;

pub(super) const NATIVE_BEADS_SCHEMA_VERSION: i64 = 5;
pub(super) const MIN_SUPPORTED_BEADS_SCHEMA_VERSION: i64 = 4;

pub(super) const BEADS_DDL: &str = r"
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS issues (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL UNIQUE,
    rev INTEGER NOT NULL DEFAULT 1,
    title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    design TEXT NOT NULL DEFAULT '',
    acceptance_criteria TEXT NOT NULL DEFAULT '',
    notes TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL CHECK (status IN ('open', 'in_progress', 'closed', 'deferred')),
    priority INTEGER NOT NULL CHECK (priority BETWEEN 0 AND 4),
    issue_type TEXT NOT NULL CHECK (issue_type IN ('bug', 'feature', 'task', 'epic', 'chore')),
    assignee TEXT NOT NULL DEFAULT '',
    parent_id TEXT,
    created_at TEXT NOT NULL,
    created_by TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL,
    started_at TEXT,
    closed_at TEXT,
    close_reason TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_issues_status_priority ON issues(status, priority, seq);

CREATE TABLE IF NOT EXISTS dependencies (
    issue_id TEXT NOT NULL REFERENCES issues(id),
    depends_on_id TEXT NOT NULL REFERENCES issues(id),
    type TEXT NOT NULL,
    created_at TEXT NOT NULL,
    created_by TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (issue_id, depends_on_id, type)
);
CREATE INDEX IF NOT EXISTS idx_dependencies_target ON dependencies(depends_on_id, type);

CREATE TABLE IF NOT EXISTS memories (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
";

pub(super) fn has_issues_rev_column(conn: &Connection) -> Result<bool, BeadsError> {
    let mut stmt = conn.prepare("PRAGMA table_info(issues)")?;
    let cols = stmt
        .query_map([], |row| row.get::<_, String>(1))?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(cols.iter().any(|column| column == "rev"))
}

pub(super) fn ensure_issues_rev_column(tx: &Transaction<'_>) -> Result<(), BeadsError> {
    if !has_issues_rev_column(tx)? {
        tx.execute_batch("ALTER TABLE issues ADD COLUMN rev INTEGER NOT NULL DEFAULT 1;")?;
    }
    Ok(())
}

pub(super) fn open_sqlite_wal(db_path: &Path) -> Result<Connection, BeadsError> {
    let conn = Connection::open(db_path)?;
    conn.execute_batch(
        "PRAGMA busy_timeout = 5000;
         PRAGMA foreign_keys = ON;
         PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         PRAGMA temp_store = MEMORY;",
    )?;
    Ok(conn)
}
