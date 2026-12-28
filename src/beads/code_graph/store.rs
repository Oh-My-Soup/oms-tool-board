//! Handle-confined, zero-ambient-open SQLite snapshot store lifecycle for the Beads code graph.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::Arc,
};

use oms_platform_fs_safe::{ConfinedRoot, FsSafeError};
use oms_sdk::{CancelSignal, sanitize_terminal_text};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};

use crate::{
    beads::{
        code_graph::{
            CODE_GRAPH_DATABASE_FILE, CodeGraphChangeKind, CodeGraphError,
            extract::{ExtractedEdge, ExtractedSymbol},
            schema::{
                compute_workspace_identity, initialize_or_rebuild_schema,
                verify_readonly_schema_and_workspace,
            },
        },
        repository::BEADS_DIR_NAME,
    },
    database::{ConfinedSqliteDir, SaveSnapshotError, SqlitePathCheckError, WriteBudgetMeter},
};

const MAX_GITIGNORE_BYTES: usize = 64 * 1024;
const DEFAULT_CODE_GRAPH_GITIGNORE: &[u8] = b"oms-graph.sqlite*\n";

/// Cached file metadata keyed by raw workspace-relative path for incremental skip checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ExistingFileState {
    pub(crate) content_hash: Option<String>,
    pub(crate) size_bytes: u64,
    pub(crate) mtime_secs: u64,
    pub(crate) indexed_unix_secs: u64,
    pub(crate) extraction_fingerprint: String,
    pub(crate) oversized: bool,
}

/// Full file upsert payload staged inside an atomic run-specific batch.
#[derive(Debug, Clone)]
pub(crate) struct FileWriteRecord {
    pub(crate) kind: CodeGraphChangeKind,
    pub(crate) raw_path: String,
    pub(crate) content_hash: Option<String>,
    pub(crate) size_bytes: u64,
    pub(crate) mtime_secs: u64,
    pub(crate) indexed_unix_secs: u64,
    pub(crate) language: String,
    pub(crate) indexed_at: String,
    pub(crate) extraction_fingerprint: String,
    pub(crate) oversized: bool,
    pub(crate) symbols: Vec<ExtractedSymbol>,
    pub(crate) edges: Vec<ExtractedEdge>,
    pub(crate) symbols_truncated: bool,
    pub(crate) edges_truncated: bool,
}

/// Metadata-only refresh staged when file mtime changed but SHA-256 content matched.
#[derive(Debug, Clone)]
pub(crate) struct FileRefreshRecord {
    pub(crate) raw_path: String,
    pub(crate) size_bytes: u64,
    pub(crate) mtime_secs: u64,
    pub(crate) indexed_unix_secs: u64,
}

/// Parameters for opening a new active index run in `index_runs`.
pub(crate) struct RunBeginMeta<'a> {
    pub(crate) run_id: &'a str,
    pub(crate) started_at: &'a str,
    pub(crate) scope_subpath: Option<&'a str>,
    pub(crate) extraction_fingerprint: &'a str,
    pub(crate) config_fingerprint: &'a str,
}

/// Staged batch commit parameters passed from [`BeadsCodeGraphIndexer`](super::BeadsCodeGraphIndexer).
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

/// Run completion counters committed when an index run promotes or aborts.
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

/// Promotion metadata committed atomically with a completed generation.
pub(crate) struct RunPromotionMeta<'a> {
    pub(crate) started_unix_secs: u64,
    pub(crate) scope_subpath: Option<&'a str>,
    pub(crate) extraction_fingerprint: &'a str,
    pub(crate) config_fingerprint: &'a str,
}

/// Thread-safe handle-confined SQLite store for the derived Beads workspace code graph
/// (`.beads/oms-graph.sqlite`).
///
/// SQLite executes strictly in memory (`Connection::open_in_memory()` + `rusqlite::serialize` /
/// `deserialize_read_exact`), while all reads, exclusive lockfiles, atomic writes, and permission
/// hardening run exclusively through the held [`ConfinedRoot`] directory handle with zero ambient
/// SQLite/WAL/SHM disk opens.
#[derive(Clone)]
pub struct BeadsCodeGraphStore {
    root: PathBuf,
    beads_dir: PathBuf,
    db_path: PathBuf,
    confined_sqlite: Arc<ConfinedSqliteDir>,
    workspace_identity: String,
    initial_bytes_written: u64,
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
    /// Open or initialize the derived code-graph store under `workspace_root/.beads`.
    ///
    /// Pins open directory handles on the canonical workspace root and `.beads`, rejects symlinks
    /// and pre-planted `-wal`/`-shm`/`-journal` sidecars fail-closed, initializes schema v2 bound
    /// to workspace identity strictly in memory, and persists `.beads/oms-graph.sqlite` atomically
    /// with owner-only permissions (`0o600` on Unix via `fchmod` on the confined descriptor;
    /// owner-only ACL on Windows).
    pub fn open(workspace_root: impl Into<PathBuf>) -> Result<Self, CodeGraphError> {
        Self::open_with_write_budget(workspace_root, None, &CancelSignal::never())
    }

    pub(crate) fn open_with_write_budget(
        workspace_root: impl Into<PathBuf>,
        max_write_bytes: Option<u64>,
        cancel: &CancelSignal,
    ) -> Result<Self, CodeGraphError> {
        if cancel.is_cancelled() {
            return Err(CodeGraphError::Cancelled);
        }
        let root = workspace_root.into();
        let beads_dir = root.join(BEADS_DIR_NAME);
        let db_path = beads_dir.join(CODE_GRAPH_DATABASE_FILE);

        let mut meter = WriteBudgetMeter::new(max_write_bytes, 0);
        let dir = ConfinedSqliteDir::open_or_create(
            &root,
            BEADS_DIR_NAME,
            CODE_GRAPH_DATABASE_FILE,
            Some((".gitignore", DEFAULT_CODE_GRAPH_GITIGNORE)),
            Some(&mut meter),
        )
        .map_err(map_save_error)?;

        let workspace_identity = compute_workspace_identity(dir.canonical_root());
        dir.with_exclusive_lock(
            cancel,
            Some(&mut meter),
            || CodeGraphError::Cancelled,
            |written, limit| CodeGraphError::WriteBudgetExceeded {
                written_bytes: written,
                limit_bytes: limit,
            },
            map_path_check_error,
            |mut budget| {
                ensure_code_graph_gitignore(dir.workspace_handle(), budget.as_deref_mut())?;
                let mut conn = match dir.load_in_memory_connection(false, false) {
                    Ok(Some(existing)) => existing,
                    Ok(None) => {
                        ConfinedSqliteDir::open_empty_in_memory().map_err(map_path_check_error)?
                    }
                    Err(SqlitePathCheckError::Rejected(msg))
                        if msg.contains("valid SQLite database header") =>
                    {
                        ConfinedSqliteDir::open_empty_in_memory().map_err(map_path_check_error)?
                    }
                    Err(err) => return Err(map_path_check_error(err)),
                };
                let changed = initialize_or_rebuild_schema(&mut conn, &workspace_identity)?;
                if changed {
                    dir.save_in_memory_connection(&mut conn, budget)
                        .map_err(map_save_error)?;
                } else {
                    dir.harden_sqlite_file_locked(budget)
                        .map_err(map_save_error)?;
                }
                Ok(())
            },
        )?;

        Ok(Self {
            root,
            beads_dir,
            db_path,
            confined_sqlite: Arc::new(dir),
            workspace_identity,
            initial_bytes_written: meter.bytes_written(),
        })
    }

    /// Open an existing derived code-graph store strictly read-only without creating directories,
    /// files, lockfiles, or mutating `.gitignore`.
    ///
    /// Returns `Ok(None)` if `.beads/oms-graph.sqlite` does not yet exist, does not match
    /// [`CODE_GRAPH_SCHEMA_VERSION`](super::CODE_GRAPH_SCHEMA_VERSION), is bound to a different
    /// workspace identity, or has no completed promoted generation. Rejects symlinks and live
    /// directory swaps fail-closed.
    pub fn open_readonly(
        workspace_root: impl Into<PathBuf>,
    ) -> Result<Option<Self>, CodeGraphError> {
        let root = workspace_root.into();
        let beads_dir = root.join(BEADS_DIR_NAME);
        let db_path = beads_dir.join(CODE_GRAPH_DATABASE_FILE);

        let dir = match ConfinedSqliteDir::open_existing_readonly(
            &root,
            BEADS_DIR_NAME,
            CODE_GRAPH_DATABASE_FILE,
        ) {
            Ok(dir) => dir,
            Err(SqlitePathCheckError::NotFound) => return Ok(None),
            Err(err) => return Err(map_path_check_error(err)),
        };

        let conn = match dir.load_in_memory_connection(true, true) {
            Ok(Some(conn)) => conn,
            Ok(None) | Err(SqlitePathCheckError::NotFound) => return Ok(None),
            Err(SqlitePathCheckError::Rejected(msg))
                if msg.contains("valid SQLite database header") || msg.contains("is empty") =>
            {
                return Ok(None);
            }
            Err(err) => return Err(map_path_check_error(err)),
        };

        let workspace_identity = compute_workspace_identity(dir.canonical_root());
        if !verify_readonly_schema_and_workspace(&conn, &workspace_identity)? {
            return Ok(None);
        }

        Ok(Some(Self {
            root,
            beads_dir,
            db_path,
            confined_sqlite: Arc::new(dir),
            workspace_identity,
            initial_bytes_written: 0,
        }))
    }

    /// Configured workspace root path.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Canonicalized workspace root path used for confined traversal.
    pub fn canonical_root(&self) -> &Path {
        self.confined_sqlite.canonical_root()
    }

    /// Workspace `.beads` metadata directory path.
    pub fn beads_dir(&self) -> &Path {
        &self.beads_dir
    }

    /// Derived SQLite database path (`.beads/oms-graph.sqlite`).
    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    /// Held [`ConfinedRoot`] directory handle pinned to the workspace root.
    pub(crate) fn confined_root(&self) -> &Arc<ConfinedRoot> {
        self.confined_sqlite.workspace_handle()
    }

    pub(super) fn workspace_identity(&self) -> &str {
        &self.workspace_identity
    }

    /// Re-verify that the pinned workspace root, `.beads`, DB file, and sidecars remain bound to
    /// the held directory handles.
    pub(crate) fn verify_confinement(&self) -> Result<(), CodeGraphError> {
        self.confined_sqlite
            .verify_confinement(true)
            .map_err(map_path_check_error)
    }

    pub(crate) fn new_write_budget_meter(&self, limit_bytes: Option<u64>) -> WriteBudgetMeter {
        WriteBudgetMeter::new(limit_bytes, self.initial_bytes_written)
    }

    /// Re-apply private file permissions (`0o600` on Unix via `fchmod` on the confined descriptor;
    /// owner-only ACL on Windows) after re-verifying directory-handle confinement.
    pub fn harden_files(&self) -> Result<(), CodeGraphError> {
        self.confined_sqlite
            .harden_sqlite_file()
            .map_err(map_path_check_error)
    }

    /// Read a metadata key from `graph_meta`.
    pub fn meta(&self, key: &str) -> Result<Option<String>, CodeGraphError> {
        self.with_read_conn(|conn| {
            let value = conn
                .query_row(
                    "SELECT value FROM graph_meta WHERE key = ?1",
                    params![key],
                    |row| row.get::<_, String>(0),
                )
                .optional()?;
            Ok(value.map(|text| sanitize_terminal_text(&text)))
        })
    }

    /// Write key-value entries into `graph_meta` inside an atomic locked snapshot commit.
    pub fn set_meta(&self, entries: &[(&str, &str)]) -> Result<(), CodeGraphError> {
        if entries.is_empty() {
            return Ok(());
        }
        self.with_write_tx(&CancelSignal::never(), None, |tx| {
            for (key, value) in entries {
                tx.execute(
                    "INSERT INTO graph_meta (key, value) VALUES (?1, ?2)
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    params![key, value],
                )?;
            }
            Ok(())
        })
    }

    /// Load a fresh handle-confined read-only in-memory snapshot for query/status inspection.
    pub(super) fn with_read_conn<T>(
        &self,
        action: impl FnOnce(&Connection) -> Result<T, CodeGraphError>,
    ) -> Result<T, CodeGraphError> {
        let conn = self
            .confined_sqlite
            .load_in_memory_connection(true, true)
            .map_err(map_path_check_error)?
            .ok_or_else(|| {
                CodeGraphError::InvalidPath("code-graph sqlite database not found".into())
            })?;
        action(&conn)
    }

    pub(super) fn with_write_tx<T>(
        &self,
        cancel: &CancelSignal,
        budget: Option<&mut WriteBudgetMeter>,
        action: impl FnOnce(&Transaction<'_>) -> Result<T, CodeGraphError>,
    ) -> Result<T, CodeGraphError> {
        self.confined_sqlite.with_exclusive_lock(
            cancel,
            budget,
            || CodeGraphError::Cancelled,
            |written, limit| CodeGraphError::WriteBudgetExceeded {
                written_bytes: written,
                limit_bytes: limit,
            },
            map_path_check_error,
            |active_budget| {
                let mut conn = self
                    .confined_sqlite
                    .load_in_memory_connection(false, true)
                    .map_err(map_path_check_error)?
                    .ok_or_else(|| {
                        CodeGraphError::InvalidPath("code-graph sqlite database not found".into())
                    })?;
                let result = {
                    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
                    let out = action(&tx)?;
                    tx.commit()?;
                    out
                };
                self.confined_sqlite
                    .save_in_memory_connection(&mut conn, active_budget)
                    .map_err(map_save_error)?;
                Ok(result)
            },
        )
    }

    pub(crate) fn load_existing_file_index(
        &self,
    ) -> Result<BTreeMap<String, ExistingFileState>, CodeGraphError> {
        self.with_read_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT path, content_hash, size_bytes, mtime_secs, indexed_unix_secs,
                        extraction_fingerprint, oversized
                 FROM files",
            )?;
            let rows = stmt
                .query_map([], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        ExistingFileState {
                            content_hash: row.get(1)?,
                            size_bytes: u64::try_from(row.get::<_, i64>(2)?).unwrap_or(0),
                            mtime_secs: u64::try_from(row.get::<_, i64>(3)?).unwrap_or(0),
                            indexed_unix_secs: u64::try_from(row.get::<_, i64>(4)?).unwrap_or(0),
                            extraction_fingerprint: row.get(5)?,
                            oversized: row.get::<_, i64>(6)? != 0,
                        },
                    ))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows.into_iter().collect())
        })
    }
}

fn ensure_code_graph_gitignore(
    workspace_handle: &ConfinedRoot,
    mut budget: Option<&mut WriteBudgetMeter>,
) -> Result<(), CodeGraphError> {
    let gitignore_rel = format!("{BEADS_DIR_NAME}/.gitignore");
    let existing = match workspace_handle.read_file_bounded(&gitignore_rel, MAX_GITIGNORE_BYTES) {
        Ok(bounded) => {
            if bounded.truncated {
                return Err(CodeGraphError::InvalidConfig(format!(
                    "`{gitignore_rel}` exceeds the {MAX_GITIGNORE_BYTES} byte limit"
                )));
            }
            String::from_utf8(bounded.bytes).map_err(|_| {
                CodeGraphError::InvalidConfig(format!("`{gitignore_rel}` is not valid UTF-8"))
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
    let bytes_to_write = u64::try_from(updated.len()).unwrap_or(u64::MAX);
    if let Some(meter) = budget.as_deref_mut() {
        meter
            .check_additional(bytes_to_write)
            .map_err(|(written, limit)| CodeGraphError::WriteBudgetExceeded {
                written_bytes: written,
                limit_bytes: limit,
            })?;
    }
    workspace_handle
        .write_file_atomic(&gitignore_rel, updated.as_bytes(), false, true)
        .map_err(|err| match err {
            FsSafeError::SymlinkBlocked { path } => CodeGraphError::SymlinkRejected(format!(
                "refusing symlinked `.beads/.gitignore` (`{path}`)"
            )),
            other => CodeGraphError::FsSafe(other),
        })?;
    if let Some(meter) = budget {
        meter.charge(bytes_to_write).map_err(|(written, limit)| {
            CodeGraphError::WriteBudgetExceeded {
                written_bytes: written,
                limit_bytes: limit,
            }
        })?;
    }
    Ok(())
}

fn map_save_error(err: SaveSnapshotError) -> CodeGraphError {
    match err {
        SaveSnapshotError::BudgetExceeded {
            written_bytes,
            limit_bytes,
        } => CodeGraphError::WriteBudgetExceeded {
            written_bytes,
            limit_bytes,
        },
        SaveSnapshotError::Path(path_err) => map_path_check_error(path_err),
    }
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

pub(super) fn checked_i64_from_u64(value: u64, label: &'static str) -> Result<i64, CodeGraphError> {
    i64::try_from(value).map_err(|_| CodeGraphError::ArithmeticOverflow(label))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_with_write_budget_rejects_under_budget_bootstrap_before_creating_beads_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("workspace");
        std::fs::create_dir_all(&ws).unwrap();

        let res = BeadsCodeGraphStore::open_with_write_budget(&ws, Some(8), &CancelSignal::never());
        assert!(matches!(
            res,
            Err(CodeGraphError::WriteBudgetExceeded { .. })
        ));
        assert!(
            !ws.join(BEADS_DIR_NAME).exists(),
            "under-budget store open must fail BEFORE creating `.beads` or `.beads/.gitignore`"
        );
    }
}
