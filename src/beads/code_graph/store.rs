//! Confined SQLite WAL storage lifecycle and transactional writers for the Beads code graph.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard},
};

use oms_platform_fs_safe::{ConfinedRoot, FsSafeError};
use oms_platform_user::private::harden_sqlite_db_files;
use oms_sdk::sanitize_terminal_text;
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};

use crate::{
    beads::{
        code_graph::{
            CODE_GRAPH_DATABASE_FILE, CODE_GRAPH_SCHEMA_VERSION, CodeGraphChangeKind,
            CodeGraphError,
            extract::{ExtractedEdge, ExtractedSymbol},
        },
        repository::BEADS_DIR_NAME,
        timestamp::{format_unix_ms_iso, parse_iso_timestamp_ms},
    },
    database::{
        SqlitePathCheckError, open_sqlite_readonly, open_sqlite_wal, prepare_sqlite_parent_dirs,
        validate_sqlite_db_and_sidecars, validate_sqlite_parent_dirs_readonly,
    },
};

const STALE_RUN_TIMEOUT_MS: i128 = 30_000;
const MAX_RETAINED_RUNS: usize = 64;
const MAX_GITIGNORE_BYTES: usize = 64 * 1024;

const CODE_GRAPH_DDL: &str = r"
CREATE TABLE IF NOT EXISTS graph_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS files (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    path TEXT NOT NULL UNIQUE,
    content_hash TEXT,
    size_bytes INTEGER NOT NULL,
    mtime_secs INTEGER NOT NULL,
    language TEXT NOT NULL,
    indexed_at TEXT NOT NULL,
    run_id TEXT NOT NULL,
    oversized INTEGER NOT NULL DEFAULT 0,
    symbols_truncated INTEGER NOT NULL DEFAULT 0,
    edges_truncated INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_code_graph_files_path ON files(path);
CREATE INDEX IF NOT EXISTS idx_code_graph_files_language ON files(language);

CREATE TABLE IF NOT EXISTS symbols (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    file_id INTEGER NOT NULL REFERENCES files(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    kind TEXT NOT NULL,
    line INTEGER NOT NULL,
    visibility TEXT NOT NULL DEFAULT '',
    signature TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_code_graph_symbols_file ON symbols(file_id);
CREATE INDEX IF NOT EXISTS idx_code_graph_symbols_name ON symbols(name);
CREATE INDEX IF NOT EXISTS idx_code_graph_symbols_name_nocase ON symbols(name COLLATE NOCASE);

CREATE TABLE IF NOT EXISTS edges (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_file_id INTEGER NOT NULL REFERENCES files(id) ON DELETE CASCADE,
    target TEXT NOT NULL,
    resolved_path TEXT,
    kind TEXT NOT NULL,
    line INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_code_graph_edges_source ON edges(source_file_id);
CREATE INDEX IF NOT EXISTS idx_code_graph_edges_target ON edges(target);
CREATE INDEX IF NOT EXISTS idx_code_graph_edges_target_nocase ON edges(target COLLATE NOCASE);
CREATE INDEX IF NOT EXISTS idx_code_graph_edges_resolved ON edges(resolved_path);

CREATE TABLE IF NOT EXISTS index_runs (
    id TEXT PRIMARY KEY,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    heartbeat_at TEXT NOT NULL,
    files_scanned INTEGER NOT NULL DEFAULT 0,
    files_changed INTEGER NOT NULL DEFAULT 0,
    files_removed INTEGER NOT NULL DEFAULT 0,
    files_skipped_mtime INTEGER NOT NULL DEFAULT 0,
    files_skipped_hash INTEGER NOT NULL DEFAULT 0,
    partial_coverage INTEGER NOT NULL DEFAULT 0,
    aborted INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS graph_changes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    ref_path TEXT NOT NULL,
    detail_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_code_graph_changes_run_id ON graph_changes(run_id);
";

const DROP_DERIVED_TABLES_SQL: &str = r"
DROP TABLE IF EXISTS graph_changes;
DROP TABLE IF EXISTS index_runs;
DROP TABLE IF EXISTS edges;
DROP TABLE IF EXISTS symbols;
DROP TABLE IF EXISTS files;
DROP TABLE IF EXISTS graph_meta;
";

/// Cached file metadata keyed by raw workspace-relative path for incremental skip checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ExistingFileState {
    pub(crate) content_hash: Option<String>,
    pub(crate) size_bytes: u64,
    pub(crate) mtime_secs: u64,
    pub(crate) oversized: bool,
}

/// Full file upsert payload committed inside an atomic batch.
#[derive(Debug, Clone)]
pub(crate) struct FileWriteRecord {
    pub(crate) kind: CodeGraphChangeKind,
    pub(crate) raw_path: String,
    pub(crate) content_hash: Option<String>,
    pub(crate) size_bytes: u64,
    pub(crate) mtime_secs: u64,
    pub(crate) language: String,
    pub(crate) indexed_at: String,
    pub(crate) oversized: bool,
    pub(crate) symbols: Vec<ExtractedSymbol>,
    pub(crate) edges: Vec<ExtractedEdge>,
    pub(crate) symbols_truncated: bool,
    pub(crate) edges_truncated: bool,
}

/// Metadata-only refresh committed when file mtime changed but SHA-256 content matched.
#[derive(Debug, Clone)]
pub(crate) struct FileRefreshRecord {
    pub(crate) raw_path: String,
    pub(crate) size_bytes: u64,
    pub(crate) mtime_secs: u64,
}

/// Batch commit parameters passed from [`BeadsCodeGraphIndexer`](super::BeadsCodeGraphIndexer).
pub(crate) struct IndexBatchUpdate<'a> {
    pub(crate) run_id: &'a str,
    pub(crate) heartbeat_at: &'a str,
    pub(crate) files_scanned: usize,
    pub(crate) files_changed: usize,
    pub(crate) files_removed: usize,
    pub(crate) files_skipped_mtime: usize,
    pub(crate) files_skipped_hash: usize,
    pub(crate) partial_coverage: bool,
    pub(crate) writes: &'a [FileWriteRecord],
    pub(crate) refreshes: &'a [FileRefreshRecord],
    pub(crate) removed_paths: &'a [String],
}

/// Run completion counters committed when an index run finishes or aborts.
pub(crate) struct RunCompletion<'a> {
    pub(crate) run_id: &'a str,
    pub(crate) finished_at: &'a str,
    pub(crate) files_scanned: usize,
    pub(crate) files_changed: usize,
    pub(crate) files_removed: usize,
    pub(crate) files_skipped_mtime: usize,
    pub(crate) files_skipped_hash: usize,
    pub(crate) partial_coverage: bool,
}

/// Thread-safe confined SQLite WAL store for the derived Beads workspace code graph
/// (`.beads/oms-graph.sqlite`).
#[derive(Clone)]
pub struct BeadsCodeGraphStore {
    root: PathBuf,
    canonical_root: PathBuf,
    beads_dir: PathBuf,
    db_path: PathBuf,
    canonical_db_path: PathBuf,
    conn: Arc<Mutex<Connection>>,
}

impl std::fmt::Debug for BeadsCodeGraphStore {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("BeadsCodeGraphStore")
            .field("root", &self.root)
            .field("db_path", &self.db_path)
            .finish_non_exhaustive()
    }
}

impl BeadsCodeGraphStore {
    /// Open or initialize the derived SQLite WAL code-graph store under `workspace_root/.beads`.
    ///
    /// Enforces symlink confinement on `.beads`, `oms-graph.sqlite`, and its `-wal`/`-shm`/
    /// `-journal` sidecars, tolerates OS ancestor symlinks above `workspace_root` (such as macOS
    /// `/var -> /private/var`), opens SQLite with `SQLITE_OPEN_NOFOLLOW`, and hardens database
    /// file permissions via [`oms_platform_user::private::harden_sqlite_db_files`].
    pub fn open(workspace_root: impl Into<PathBuf>) -> Result<Self, CodeGraphError> {
        let root = workspace_root.into();
        let beads_dir = root.join(BEADS_DIR_NAME);
        let db_path = beads_dir.join(CODE_GRAPH_DATABASE_FILE);

        prepare_sqlite_parent_dirs(&db_path, Some(&root)).map_err(map_path_check_error)?;
        validate_sqlite_db_and_sidecars(&db_path, false).map_err(map_path_check_error)?;

        let canonical_root = oms_platform_user::canonicalize(&root)?;
        let canonical_beads_dir = oms_platform_user::canonicalize(&beads_dir)?;
        if canonical_beads_dir != canonical_root.join(BEADS_DIR_NAME) {
            return Err(CodeGraphError::SymlinkRejected(format!(
                "`{}` resolves outside confined workspace root",
                beads_dir.display()
            )));
        }
        let canonical_db_path = canonical_beads_dir.join(CODE_GRAPH_DATABASE_FILE);
        validate_sqlite_db_and_sidecars(&canonical_db_path, false).map_err(map_path_check_error)?;
        match oms_platform_user::private::create_new_file(&canonical_db_path) {
            Ok(file) => drop(file),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(CodeGraphError::Io(err)),
        }

        let mut conn = open_sqlite_wal(&canonical_db_path)?;
        harden_sqlite_db_files(&canonical_db_path)?;
        initialize_or_rebuild_schema(&mut conn)?;
        ensure_code_graph_gitignore(&canonical_beads_dir)?;
        harden_sqlite_db_files(&canonical_db_path)?;

        Ok(Self {
            root,
            canonical_root,
            beads_dir,
            db_path,
            canonical_db_path,
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Open an existing derived code-graph store strictly read-only without creating directories,
    /// files, or mutating `.gitignore`.
    ///
    /// Returns `Ok(None)` if `.beads/oms-graph.sqlite` does not yet exist or does not match
    /// [`CODE_GRAPH_SCHEMA_VERSION`]. Still rejects symlinks on `.beads`, the database file, and
    /// its `-wal`/`-shm`/`-journal` sidecars fail-closed.
    pub fn open_readonly(
        workspace_root: impl Into<PathBuf>,
    ) -> Result<Option<Self>, CodeGraphError> {
        let root = workspace_root.into();
        let beads_dir = root.join(BEADS_DIR_NAME);
        let db_path = beads_dir.join(CODE_GRAPH_DATABASE_FILE);

        match validate_sqlite_parent_dirs_readonly(&db_path, Some(&root)) {
            Ok(()) => {}
            Err(SqlitePathCheckError::NotFound) => return Ok(None),
            Err(err) => return Err(map_path_check_error(err)),
        }
        match validate_sqlite_db_and_sidecars(&db_path, true) {
            Ok(()) => {}
            Err(SqlitePathCheckError::NotFound) => return Ok(None),
            Err(err) => return Err(map_path_check_error(err)),
        }

        let canonical_root = oms_platform_user::canonicalize(&root)?;
        let canonical_beads_dir = oms_platform_user::canonicalize(&beads_dir)?;
        if canonical_beads_dir != canonical_root.join(BEADS_DIR_NAME) {
            return Err(CodeGraphError::SymlinkRejected(format!(
                "`{}` resolves outside confined workspace root",
                beads_dir.display()
            )));
        }
        let canonical_db_path = canonical_beads_dir.join(CODE_GRAPH_DATABASE_FILE);
        validate_sqlite_db_and_sidecars(&canonical_db_path, true).map_err(map_path_check_error)?;

        let conn = open_sqlite_readonly(&canonical_db_path)?;
        let version: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        if version != CODE_GRAPH_SCHEMA_VERSION {
            return Ok(None);
        }

        Ok(Some(Self {
            root,
            canonical_root,
            beads_dir,
            db_path,
            canonical_db_path,
            conn: Arc::new(Mutex::new(conn)),
        }))
    }

    /// Configured workspace root path.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Canonicalized workspace root path used for confined traversal.
    pub fn canonical_root(&self) -> &Path {
        &self.canonical_root
    }

    /// Workspace `.beads` metadata directory path.
    pub fn beads_dir(&self) -> &Path {
        &self.beads_dir
    }

    /// Derived SQLite database path (`.beads/oms-graph.sqlite`).
    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    /// Re-apply private file permissions (`0600` / owner-only ACL) to the database and active
    /// WAL/SHM sidecars.
    pub fn harden_files(&self) -> Result<(), CodeGraphError> {
        harden_sqlite_db_files(&self.canonical_db_path)?;
        Ok(())
    }

    /// Read a metadata key from `graph_meta`.
    pub fn meta(&self, key: &str) -> Result<Option<String>, CodeGraphError> {
        let guard = self.lock_conn()?;
        let value = guard
            .query_row(
                "SELECT value FROM graph_meta WHERE key = ?1",
                params![key],
                |row| row.get::<_, String>(0),
            )
            .optional()?;
        Ok(value.map(|text| sanitize_terminal_text(&text)))
    }

    /// Write key-value entries into `graph_meta` inside an atomic `BEGIN IMMEDIATE` transaction.
    pub fn set_meta(&self, entries: &[(&str, &str)]) -> Result<(), CodeGraphError> {
        if entries.is_empty() {
            return Ok(());
        }
        let mut guard = self.lock_conn()?;
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
        for (key, value) in entries {
            tx.execute(
                "INSERT INTO graph_meta (key, value) VALUES (?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![key, value],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub(super) fn lock_conn(&self) -> Result<MutexGuard<'_, Connection>, CodeGraphError> {
        self.conn.lock().map_err(|_| CodeGraphError::LockPoisoned)
    }

    pub(crate) fn load_existing_file_index(
        &self,
    ) -> Result<BTreeMap<String, ExistingFileState>, CodeGraphError> {
        let guard = self.lock_conn()?;
        let mut stmt = guard
            .prepare("SELECT path, content_hash, size_bytes, mtime_secs, oversized FROM files")?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    ExistingFileState {
                        content_hash: row.get(1)?,
                        size_bytes: u64::try_from(row.get::<_, i64>(2)?).unwrap_or(0),
                        mtime_secs: u64::try_from(row.get::<_, i64>(3)?).unwrap_or(0),
                        oversized: row.get::<_, i64>(4)? != 0,
                    },
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows.into_iter().collect())
    }

    pub(crate) fn begin_run(
        &self,
        run_id: &str,
        started_at: &str,
    ) -> Result<usize, CodeGraphError> {
        let mut guard = self.lock_conn()?;
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let abandoned = abandon_stale_runs_in_tx(&tx, started_at)?;
        let active: Option<String> = tx
            .query_row(
                "SELECT id FROM index_runs
                 WHERE finished_at IS NULL
                 ORDER BY heartbeat_at DESC, started_at DESC
                 LIMIT 1",
                [],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(active_id) = active {
            return Err(CodeGraphError::RunInProgress { run_id: active_id });
        }
        tx.execute(
            "INSERT INTO index_runs (
                id, started_at, finished_at, heartbeat_at,
                files_scanned, files_changed, files_removed,
                files_skipped_mtime, files_skipped_hash, partial_coverage, aborted
             ) VALUES (?1, ?2, NULL, ?2, 0, 0, 0, 0, 0, 0, 0)",
            params![run_id, started_at],
        )?;
        tx.commit()?;
        Ok(abandoned)
    }

    pub(crate) fn record_batch(&self, batch: &IndexBatchUpdate<'_>) -> Result<(), CodeGraphError> {
        let mut guard = self.lock_conn()?;
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;

        for write in batch.writes {
            let size_i64 = checked_i64_from_u64(write.size_bytes, "file.size_bytes")?;
            let mtime_i64 = checked_i64_from_u64(write.mtime_secs, "file.mtime_secs")?;
            tx.execute(
                "INSERT INTO files (
                    path, content_hash, size_bytes, mtime_secs, language, indexed_at, run_id,
                    oversized, symbols_truncated, edges_truncated
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                 ON CONFLICT(path) DO UPDATE SET
                    content_hash = excluded.content_hash,
                    size_bytes = excluded.size_bytes,
                    mtime_secs = excluded.mtime_secs,
                    language = excluded.language,
                    indexed_at = excluded.indexed_at,
                    run_id = excluded.run_id,
                    oversized = excluded.oversized,
                    symbols_truncated = excluded.symbols_truncated,
                    edges_truncated = excluded.edges_truncated",
                params![
                    write.raw_path,
                    write.content_hash,
                    size_i64,
                    mtime_i64,
                    write.language,
                    write.indexed_at,
                    batch.run_id,
                    i64::from(write.oversized),
                    i64::from(write.symbols_truncated),
                    i64::from(write.edges_truncated),
                ],
            )?;

            let file_id: i64 = tx.query_row(
                "SELECT id FROM files WHERE path = ?1",
                params![write.raw_path],
                |row| row.get(0),
            )?;
            tx.execute("DELETE FROM symbols WHERE file_id = ?1", params![file_id])?;
            tx.execute(
                "DELETE FROM edges WHERE source_file_id = ?1",
                params![file_id],
            )?;

            for symbol in &write.symbols {
                let line_i64 = checked_i64_from_usize(symbol.line, "symbol.line")?;
                tx.execute(
                    "INSERT INTO symbols (file_id, name, kind, line, visibility, signature)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![
                        file_id,
                        symbol.name,
                        symbol.kind.as_str(),
                        line_i64,
                        symbol.visibility,
                        symbol.signature,
                    ],
                )?;
            }

            for edge in &write.edges {
                let line_i64 = checked_i64_from_usize(edge.line, "edge.line")?;
                tx.execute(
                    "INSERT INTO edges (source_file_id, target, resolved_path, kind, line)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![
                        file_id,
                        edge.target,
                        edge.resolved_path,
                        edge.kind.as_str(),
                        line_i64,
                    ],
                )?;
            }

            let detail_json = serde_json::json!({
                "contentHash": write.content_hash,
                "sizeBytes": write.size_bytes,
                "mtimeSecs": write.mtime_secs,
                "language": write.language,
                "oversized": write.oversized,
                "symbolCount": write.symbols.len(),
                "edgeCount": write.edges.len(),
            })
            .to_string();
            tx.execute(
                "INSERT INTO graph_changes (run_id, kind, ref_path, detail_json)
                 VALUES (?1, ?2, ?3, ?4)",
                params![
                    batch.run_id,
                    write.kind.as_str(),
                    write.raw_path,
                    detail_json
                ],
            )?;
        }

        for refresh in batch.refreshes {
            let size_i64 = checked_i64_from_u64(refresh.size_bytes, "refresh.size_bytes")?;
            let mtime_i64 = checked_i64_from_u64(refresh.mtime_secs, "refresh.mtime_secs")?;
            tx.execute(
                "UPDATE files SET size_bytes = ?1, mtime_secs = ?2 WHERE path = ?3",
                params![size_i64, mtime_i64, refresh.raw_path],
            )?;
        }

        for removed in batch.removed_paths {
            tx.execute("DELETE FROM files WHERE path = ?1", params![removed])?;
            tx.execute(
                "INSERT INTO graph_changes (run_id, kind, ref_path, detail_json)
                 VALUES (?1, 'removed', ?2, '{}')",
                params![batch.run_id, removed],
            )?;
        }

        let updated = tx.execute(
            "UPDATE index_runs
             SET heartbeat_at = ?1,
                 files_scanned = ?2,
                 files_changed = ?3,
                 files_removed = ?4,
                 files_skipped_mtime = ?5,
                 files_skipped_hash = ?6,
                 partial_coverage = ?7
             WHERE id = ?8 AND finished_at IS NULL",
            params![
                batch.heartbeat_at,
                checked_i64_from_usize(batch.files_scanned, "run.files_scanned")?,
                checked_i64_from_usize(batch.files_changed, "run.files_changed")?,
                checked_i64_from_usize(batch.files_removed, "run.files_removed")?,
                checked_i64_from_usize(batch.files_skipped_mtime, "run.files_skipped_mtime")?,
                checked_i64_from_usize(batch.files_skipped_hash, "run.files_skipped_hash")?,
                i64::from(batch.partial_coverage),
                batch.run_id,
            ],
        )?;
        if updated != 1 {
            return Err(CodeGraphError::RunNotActive {
                run_id: batch.run_id.to_owned(),
            });
        }
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn finish_run(
        &self,
        done: &RunCompletion<'_>,
        indexed_unix_secs: u64,
    ) -> Result<(), CodeGraphError> {
        let mut guard = self.lock_conn()?;
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let updated = tx.execute(
            "UPDATE index_runs
             SET finished_at = ?1,
                 heartbeat_at = ?1,
                 files_scanned = ?2,
                 files_changed = ?3,
                 files_removed = ?4,
                 files_skipped_mtime = ?5,
                 files_skipped_hash = ?6,
                 partial_coverage = ?7,
                 aborted = 0
             WHERE id = ?8 AND finished_at IS NULL",
            params![
                done.finished_at,
                checked_i64_from_usize(done.files_scanned, "run.files_scanned")?,
                checked_i64_from_usize(done.files_changed, "run.files_changed")?,
                checked_i64_from_usize(done.files_removed, "run.files_removed")?,
                checked_i64_from_usize(done.files_skipped_mtime, "run.files_skipped_mtime")?,
                checked_i64_from_usize(done.files_skipped_hash, "run.files_skipped_hash")?,
                i64::from(done.partial_coverage),
                done.run_id,
            ],
        )?;
        if updated != 1 {
            return Err(CodeGraphError::RunNotActive {
                run_id: done.run_id.to_owned(),
            });
        }

        let partial_flag = if done.partial_coverage { "1" } else { "0" };
        let secs_str = indexed_unix_secs.to_string();
        for (key, value) in [
            ("last_indexed_at", done.finished_at),
            ("last_indexed_unix_secs", secs_str.as_str()),
            ("last_index_run", done.run_id),
            ("partial_coverage", partial_flag),
        ] {
            tx.execute(
                "INSERT INTO graph_meta (key, value) VALUES (?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![key, value],
            )?;
        }

        prune_old_runs_in_tx(&tx)?;
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn abort_run(&self, done: &RunCompletion<'_>) -> Result<(), CodeGraphError> {
        let mut guard = self.lock_conn()?;
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let _ = tx.execute(
            "UPDATE index_runs
             SET finished_at = ?1,
                 heartbeat_at = ?1,
                 files_scanned = ?2,
                 files_changed = ?3,
                 files_removed = ?4,
                 files_skipped_mtime = ?5,
                 files_skipped_hash = ?6,
                 partial_coverage = ?7,
                 aborted = 1
             WHERE id = ?8 AND finished_at IS NULL",
            params![
                done.finished_at,
                checked_i64_from_usize(done.files_scanned, "run.files_scanned")?,
                checked_i64_from_usize(done.files_changed, "run.files_changed")?,
                checked_i64_from_usize(done.files_removed, "run.files_removed")?,
                checked_i64_from_usize(done.files_skipped_mtime, "run.files_skipped_mtime")?,
                checked_i64_from_usize(done.files_skipped_hash, "run.files_skipped_hash")?,
                i64::from(done.partial_coverage),
                done.run_id,
            ],
        )?;
        tx.commit()?;
        Ok(())
    }
}

fn initialize_or_rebuild_schema(conn: &mut Connection) -> Result<(), CodeGraphError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let version: i64 = tx.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    if version != 0 && version != CODE_GRAPH_SCHEMA_VERSION {
        tx.execute_batch(DROP_DERIVED_TABLES_SQL)?;
    }
    tx.execute_batch(CODE_GRAPH_DDL)?;
    tx.execute_batch(&format!(
        "PRAGMA user_version = {CODE_GRAPH_SCHEMA_VERSION};"
    ))?;
    tx.commit()?;
    Ok(())
}

fn ensure_code_graph_gitignore(canonical_beads_dir: &Path) -> Result<(), CodeGraphError> {
    let confined = ConfinedRoot::open(canonical_beads_dir)?;
    let existing = match confined.read_file_bounded(".gitignore", MAX_GITIGNORE_BYTES) {
        Ok(bounded) => {
            if bounded.truncated {
                return Err(CodeGraphError::InvalidConfig(format!(
                    "`.gitignore` inside `{}` exceeds the {MAX_GITIGNORE_BYTES} byte limit",
                    canonical_beads_dir.display()
                )));
            }
            String::from_utf8(bounded.bytes).map_err(|_| {
                CodeGraphError::InvalidConfig(format!(
                    "`.gitignore` inside `{}` is not valid UTF-8",
                    canonical_beads_dir.display()
                ))
            })?
        }
        Err(FsSafeError::NotFound { .. }) => String::new(),
        Err(FsSafeError::SymlinkBlocked { path }) => {
            return Err(CodeGraphError::SymlinkRejected(format!(
                "refusing symlinked `.beads/.gitignore` (`{path}`)"
            )));
        }
        Err(err) => return Err(CodeGraphError::FsSafe(err)),
    };

    let required = ["oms-graph.sqlite*"];
    let existing_lines: Vec<&str> = existing.lines().map(str::trim).collect();
    let missing: Vec<&str> = required
        .into_iter()
        .filter(|entry| !existing_lines.contains(entry))
        .collect();
    if missing.is_empty() {
        return Ok(());
    }
    let mut updated = existing;
    if !updated.is_empty() && !updated.ends_with('\n') {
        updated.push('\n');
    }
    for entry in missing {
        updated.push_str(entry);
        updated.push('\n');
    }
    confined
        .write_file_atomic(".gitignore", updated.as_bytes(), false, true)
        .map_err(|err| match err {
            FsSafeError::SymlinkBlocked { path } => CodeGraphError::SymlinkRejected(format!(
                "refusing symlinked `.beads/.gitignore` (`{path}`)"
            )),
            other => CodeGraphError::FsSafe(other),
        })?;
    Ok(())
}

fn abandon_stale_runs_in_tx(tx: &Transaction<'_>, now_iso: &str) -> Result<usize, CodeGraphError> {
    let now_ms = parse_iso_timestamp_ms(now_iso).unwrap_or(0);
    let cutoff_ms = now_ms.saturating_sub(STALE_RUN_TIMEOUT_MS).max(0);
    let cutoff_u64 = u64::try_from(cutoff_ms).unwrap_or(0);
    let cutoff_iso = format_unix_ms_iso(cutoff_u64);
    let updated = tx.execute(
        "UPDATE index_runs
         SET finished_at = ?1, heartbeat_at = ?1, aborted = 1
         WHERE finished_at IS NULL AND heartbeat_at < ?2",
        params![now_iso, cutoff_iso],
    )?;
    Ok(updated)
}

fn prune_old_runs_in_tx(tx: &Transaction<'_>) -> Result<(), CodeGraphError> {
    let retain = checked_i64_from_usize(MAX_RETAINED_RUNS, "MAX_RETAINED_RUNS")?;
    let mut stmt = tx.prepare(
        "SELECT id FROM index_runs
         WHERE finished_at IS NOT NULL
         ORDER BY started_at DESC, id DESC
         LIMIT -1 OFFSET ?1",
    )?;
    let stale_ids = stmt
        .query_map(params![retain], |row| row.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    drop(stmt);

    for old_id in stale_ids {
        tx.execute(
            "DELETE FROM graph_changes WHERE run_id = ?1",
            params![old_id],
        )?;
        tx.execute("DELETE FROM index_runs WHERE id = ?1", params![old_id])?;
    }
    Ok(())
}

fn map_path_check_error(err: SqlitePathCheckError) -> CodeGraphError {
    match err {
        SqlitePathCheckError::NotFound => {
            CodeGraphError::InvalidPath("code-graph sqlite database not found".into())
        }
        SqlitePathCheckError::Rejected(msg) => CodeGraphError::SymlinkRejected(msg),
        SqlitePathCheckError::Io(io_err) => CodeGraphError::Io(io_err),
    }
}

pub(crate) fn checked_add_usize(
    lhs: usize,
    rhs: usize,
    label: &'static str,
) -> Result<usize, CodeGraphError> {
    lhs.checked_add(rhs)
        .ok_or(CodeGraphError::ArithmeticOverflow(label))
}

pub(super) fn checked_i64_from_usize(
    value: usize,
    label: &'static str,
) -> Result<i64, CodeGraphError> {
    i64::try_from(value).map_err(|_| CodeGraphError::ArithmeticOverflow(label))
}

fn checked_i64_from_u64(value: u64, label: &'static str) -> Result<i64, CodeGraphError> {
    i64::try_from(value).map_err(|_| CodeGraphError::ArithmeticOverflow(label))
}
