//! SQLite schema v2, workspace identity binding, and extraction/config fingerprints for the
//! Beads code graph.

use std::path::Path;

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use sha2::{Digest, Sha256};

use crate::beads::code_graph::{
    CODE_GRAPH_SCHEMA_VERSION, CodeGraphConfig, CodeGraphError,
    extract::CODE_GRAPH_EXTRACTOR_VERSION,
};

/// `graph_meta` key storing the domain-separated SHA-256 identity of the confined workspace root.
pub(crate) const META_WORKSPACE_IDENTITY: &str = "workspace_identity";

/// `graph_meta` key storing the `run_id` of the latest atomically promoted generation.
pub(crate) const META_ACTIVE_GENERATION_ID: &str = "active_generation_id";

/// `graph_meta` key storing the last promoted run ID (kept in sync with `active_generation_id`).
pub(crate) const META_LAST_INDEX_RUN: &str = "last_index_run";

/// `graph_meta` key storing the ISO-8601 completion timestamp of the latest promoted generation.
pub(crate) const META_LAST_INDEXED_AT: &str = "last_indexed_at";

/// `graph_meta` key storing the run-start Unix second cutoff for racy-clean mtime checks.
pub(crate) const META_LAST_INDEXED_UNIX_SECS: &str = "last_indexed_unix_secs";

/// `graph_meta` key storing `"1"` when the global workspace index has partial coverage, `"0"`
/// only after a complete root run.
pub(crate) const META_PARTIAL_COVERAGE: &str = "partial_coverage";

/// `graph_meta` key storing the extraction fingerprint of the latest promoted run.
pub(crate) const META_EXTRACTION_FINGERPRINT: &str = "extraction_fingerprint";

/// `graph_meta` key storing the full config fingerprint of the latest promoted run.
pub(crate) const META_CONFIG_FINGERPRINT: &str = "config_fingerprint";

/// `graph_meta` key storing the last promoted scope (`""` for workspace root, or subpath).
pub(crate) const META_LAST_SCOPE: &str = "last_scope";

const REQUIRED_SCHEMA_TABLES: &[&str] = &[
    "graph_meta",
    "files",
    "symbols",
    "edges",
    "index_runs",
    "graph_changes",
    "staged_files",
    "staged_symbols",
    "staged_edges",
    "staged_refreshes",
    "staged_removals",
    "staged_changes",
];

pub(crate) const CODE_GRAPH_DDL: &str = r"
CREATE TABLE IF NOT EXISTS graph_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS files (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    path TEXT NOT NULL UNIQUE,
    parent_dir TEXT NOT NULL DEFAULT '',
    extension TEXT NOT NULL DEFAULT '',
    content_hash TEXT,
    size_bytes INTEGER NOT NULL,
    mtime_secs INTEGER NOT NULL,
    indexed_unix_secs INTEGER NOT NULL DEFAULT 0,
    language TEXT NOT NULL,
    indexed_at TEXT NOT NULL,
    run_id TEXT NOT NULL,
    extraction_fingerprint TEXT NOT NULL DEFAULT '',
    oversized INTEGER NOT NULL DEFAULT 0,
    symbols_truncated INTEGER NOT NULL DEFAULT 0,
    edges_truncated INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_code_graph_files_path ON files(path);
CREATE INDEX IF NOT EXISTS idx_code_graph_files_parent_dir ON files(parent_dir);
CREATE INDEX IF NOT EXISTS idx_code_graph_files_extension ON files(extension);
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
    workspace_identity TEXT NOT NULL DEFAULT '',
    scope_subpath TEXT,
    extraction_fingerprint TEXT NOT NULL DEFAULT '',
    config_fingerprint TEXT NOT NULL DEFAULT '',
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

CREATE TABLE IF NOT EXISTS staged_files (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL,
    path TEXT NOT NULL,
    parent_dir TEXT NOT NULL DEFAULT '',
    extension TEXT NOT NULL DEFAULT '',
    change_kind TEXT NOT NULL,
    content_hash TEXT,
    size_bytes INTEGER NOT NULL,
    mtime_secs INTEGER NOT NULL,
    indexed_unix_secs INTEGER NOT NULL DEFAULT 0,
    language TEXT NOT NULL,
    indexed_at TEXT NOT NULL,
    extraction_fingerprint TEXT NOT NULL DEFAULT '',
    oversized INTEGER NOT NULL DEFAULT 0,
    symbols_truncated INTEGER NOT NULL DEFAULT 0,
    edges_truncated INTEGER NOT NULL DEFAULT 0,
    UNIQUE(run_id, path)
);
CREATE INDEX IF NOT EXISTS idx_code_graph_staged_files_run ON staged_files(run_id);

CREATE TABLE IF NOT EXISTS staged_symbols (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    staged_file_id INTEGER NOT NULL REFERENCES staged_files(id) ON DELETE CASCADE,
    run_id TEXT NOT NULL,
    name TEXT NOT NULL,
    kind TEXT NOT NULL,
    line INTEGER NOT NULL,
    visibility TEXT NOT NULL DEFAULT '',
    signature TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_code_graph_staged_symbols_file ON staged_symbols(staged_file_id);
CREATE INDEX IF NOT EXISTS idx_code_graph_staged_symbols_run ON staged_symbols(run_id);

CREATE TABLE IF NOT EXISTS staged_edges (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    staged_file_id INTEGER NOT NULL REFERENCES staged_files(id) ON DELETE CASCADE,
    run_id TEXT NOT NULL,
    target TEXT NOT NULL,
    resolved_path TEXT,
    kind TEXT NOT NULL,
    line INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_code_graph_staged_edges_file ON staged_edges(staged_file_id);
CREATE INDEX IF NOT EXISTS idx_code_graph_staged_edges_run ON staged_edges(run_id);

CREATE TABLE IF NOT EXISTS staged_refreshes (
    run_id TEXT NOT NULL,
    path TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    mtime_secs INTEGER NOT NULL,
    indexed_unix_secs INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (run_id, path)
);

CREATE TABLE IF NOT EXISTS staged_removals (
    run_id TEXT NOT NULL,
    path TEXT NOT NULL,
    PRIMARY KEY (run_id, path)
);

CREATE TABLE IF NOT EXISTS staged_changes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    ref_path TEXT NOT NULL,
    detail_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_code_graph_staged_changes_run ON staged_changes(run_id);
";

pub(crate) const DROP_DERIVED_TABLES_SQL: &str = r"
DROP TABLE IF EXISTS staged_changes;
DROP TABLE IF EXISTS staged_removals;
DROP TABLE IF EXISTS staged_refreshes;
DROP TABLE IF EXISTS staged_edges;
DROP TABLE IF EXISTS staged_symbols;
DROP TABLE IF EXISTS staged_files;
DROP TABLE IF EXISTS graph_changes;
DROP TABLE IF EXISTS index_runs;
DROP TABLE IF EXISTS edges;
DROP TABLE IF EXISTS symbols;
DROP TABLE IF EXISTS files;
DROP TABLE IF EXISTS graph_meta;
";

/// Compute the domain-separated SHA-256 identity binding a derived code-graph database to its
/// canonical workspace root path.
pub(crate) fn compute_workspace_identity(canonical_root: &Path) -> String {
    let normalized = oms_platform_user::shell_path(canonical_root);
    let mut hasher = Sha256::new();
    hasher.update(b"oms.beads.code_graph.workspace.v2\0");
    if cfg!(windows) {
        hasher.update(normalized.to_string_lossy().to_ascii_lowercase().as_bytes());
    } else {
        hasher.update(normalized.to_string_lossy().as_bytes());
    }
    hex::encode(hasher.finalize())
}

/// Compute the deterministic per-file extraction fingerprint covering extractor logic version and
/// all config fields that alter extracted symbols/edges or oversized cutoffs.
///
/// Any change to this fingerprint invalidates mtime and content-hash fast skips so affected files
/// are re-extracted accurately without requiring `force_full`.
pub(crate) fn compute_extraction_fingerprint(config: &CodeGraphConfig) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"oms.beads.code_graph.extract.v2\0");
    hasher.update(CODE_GRAPH_EXTRACTOR_VERSION.to_le_bytes());
    hasher.update(
        u64::try_from(config.max_file_bytes)
            .unwrap_or(u64::MAX)
            .to_le_bytes(),
    );
    hasher.update(
        u64::try_from(config.max_symbols_per_file)
            .unwrap_or(u64::MAX)
            .to_le_bytes(),
    );
    hasher.update(
        u64::try_from(config.max_edges_per_file)
            .unwrap_or(u64::MAX)
            .to_le_bytes(),
    );
    hex::encode(hasher.finalize())
}

/// Compute the deterministic full run configuration fingerprint covering extraction parameters,
/// traversal bounds, filters, subpath, and granted extension allow-list.
pub(crate) fn compute_config_fingerprint(
    config: &CodeGraphConfig,
    allowed_extensions: &[String],
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"oms.beads.code_graph.config.v2\0");
    hasher.update(compute_extraction_fingerprint(config).as_bytes());
    hasher.update(b"\0");
    hasher.update(
        u64::try_from(config.max_files)
            .unwrap_or(u64::MAX)
            .to_le_bytes(),
    );
    hasher.update(
        u64::try_from(config.max_depth)
            .unwrap_or(u64::MAX)
            .to_le_bytes(),
    );
    hasher.update([
        u8::from(config.respect_gitignore),
        u8::from(config.include_hidden),
    ]);
    hasher.update(config.subpath.as_deref().unwrap_or("").trim().as_bytes());
    hasher.update(b"\0inc:");
    for pat in &config.include_patterns {
        let trimmed = pat.trim();
        if !trimmed.is_empty() {
            hasher.update(trimmed.as_bytes());
            hasher.update(b"\0");
        }
    }
    hasher.update(b"\0exc:");
    for pat in &config.exclude_patterns {
        let trimmed = pat.trim();
        if !trimmed.is_empty() {
            hasher.update(trimmed.as_bytes());
            hasher.update(b"\0");
        }
    }
    hasher.update(b"\0ext:");
    let mut sorted_exts: Vec<String> = allowed_extensions
        .iter()
        .filter_map(|raw| {
            let trimmed = raw.trim().strip_prefix('.').unwrap_or(raw.trim());
            (!trimmed.is_empty()).then(|| trimmed.to_ascii_lowercase())
        })
        .collect();
    sorted_exts.sort();
    sorted_exts.dedup();
    for ext in sorted_exts {
        hasher.update(ext.as_bytes());
        hasher.update(b"\0");
    }
    hex::encode(hasher.finalize())
}

/// Parent directory segment of a normalized POSIX relative path (`""` for workspace-root files).
pub(crate) fn parent_dir_for_path(rel_path: &str) -> &str {
    match rel_path.rsplit_once('/') {
        Some((parent, _)) => parent,
        None => "",
    }
}

/// Normalized lowercase file extension without leading dot (`""` when absent).
///
/// Mirrors [`path_matches_allowed_extensions`](super::capability::path_matches_allowed_extensions)
/// so SQL `f.extension IN (...)` filtering matches capability semantics identically.
pub(crate) fn normalized_extension_for_path(rel_path: &str) -> String {
    let file_name = rel_path.rsplit('/').next().unwrap_or(rel_path);
    Path::new(file_name)
        .extension()
        .and_then(|value| value.to_str())
        .filter(|ext| !ext.is_empty())
        .map_or_default(str::to_ascii_lowercase)
}

/// Initialize a fresh schema or rebuild an outdated/foreign-workspace derived database cleanly,
/// binding `workspace_identity`.
///
/// Returns `Ok(true)` if the database was created or rebuilt (and therefore must be persisted),
/// or `Ok(false)` if an existing valid schema bound to `workspace_identity` was already intact.
pub(crate) fn initialize_or_rebuild_schema(
    conn: &mut Connection,
    workspace_identity: &str,
) -> Result<bool, CodeGraphError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let version: i64 = tx.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    let mut needs_rebuild = version != 0 && version != CODE_GRAPH_SCHEMA_VERSION;
    let mut already_valid = false;

    if !needs_rebuild && version == CODE_GRAPH_SCHEMA_VERSION {
        if has_required_tables(&tx)? {
            let stored_ws: Option<String> = tx
                .query_row(
                    "SELECT value FROM graph_meta WHERE key = ?1",
                    params![META_WORKSPACE_IDENTITY],
                    |row| row.get(0),
                )
                .optional()?;
            if stored_ws.as_deref() == Some(workspace_identity) {
                already_valid = true;
            } else {
                needs_rebuild = true;
            }
        } else {
            needs_rebuild = true;
        }
    }

    if already_valid {
        tx.commit()?;
        return Ok(false);
    }

    if needs_rebuild {
        tx.execute_batch(DROP_DERIVED_TABLES_SQL)?;
    }
    tx.execute_batch(CODE_GRAPH_DDL)?;
    tx.execute_batch(&format!(
        "PRAGMA user_version = {CODE_GRAPH_SCHEMA_VERSION};"
    ))?;
    tx.execute(
        "INSERT INTO graph_meta (key, value) VALUES (?1, ?2)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![META_WORKSPACE_IDENTITY, workspace_identity],
    )?;
    tx.commit()?;
    Ok(true)
}

/// Verify that a read-only database matches [`CODE_GRAPH_SCHEMA_VERSION`], contains all required
/// tables, is bound to `expected_workspace_identity`, and has a completed non-aborted promoted
/// generation for this workspace.
pub(crate) fn verify_readonly_schema_and_workspace(
    conn: &Connection,
    expected_workspace_identity: &str,
) -> Result<bool, CodeGraphError> {
    let version: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    if version != CODE_GRAPH_SCHEMA_VERSION {
        return Ok(false);
    }
    if !has_required_tables(conn)? {
        return Ok(false);
    }

    let stored_ws: Option<String> = conn
        .query_row(
            "SELECT value FROM graph_meta WHERE key = ?1",
            params![META_WORKSPACE_IDENTITY],
            |row| row.get(0),
        )
        .optional()?;
    if stored_ws.as_deref() != Some(expected_workspace_identity) {
        return Ok(false);
    }

    let active_gen: Option<String> = conn
        .query_row(
            "SELECT value FROM graph_meta WHERE key = ?1",
            params![META_ACTIVE_GENERATION_ID],
            |row| row.get(0),
        )
        .optional()?;
    let Some(gen_id) = active_gen.filter(|val| !val.trim().is_empty()) else {
        return Ok(false);
    };

    let valid_gen: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM index_runs
             WHERE id = ?1
               AND finished_at IS NOT NULL
               AND aborted = 0
               AND workspace_identity = ?2",
            params![gen_id, expected_workspace_identity],
            |row| row.get(0),
        )
        .optional()?;
    Ok(valid_gen == Some(1))
}

fn has_required_tables(conn: &Connection) -> Result<bool, CodeGraphError> {
    for table in REQUIRED_SCHEMA_TABLES {
        let present: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1",
                params![table],
                |row| row.get(0),
            )
            .optional()?;
        if present != Some(1) {
            return Ok(false);
        }
    }
    Ok(true)
}
