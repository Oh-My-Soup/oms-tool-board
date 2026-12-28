//! Read-only status, file, symbol, edge, and run queries for [`BeadsCodeGraphStore`].

use std::collections::BTreeMap;

use oms_contracts::RelativeResourcePath;
use oms_platform_fs_safe::EntryKind;
use oms_sdk::{CancelSignal, sanitize_terminal_text};
use rusqlite::{Connection, OptionalExtension, params, params_from_iter, types::Value as SqlValue};

use crate::beads::code_graph::{
    BeadsCodeGraphStore, CodeGraphChange, CodeGraphChangeKind, CodeGraphEdge, CodeGraphEdgeKind,
    CodeGraphError, CodeGraphFile, CodeGraphIndexRun, CodeGraphQuery, CodeGraphQueryKind,
    CodeGraphQueryResult, CodeGraphStatusReport, CodeGraphSymbol, CodeGraphSymbolKind,
    HARD_MAX_FILE_BYTES, HARD_MAX_FILES, HARD_MAX_QUERY_RESULTS, MAX_QUERY_LEN,
    extract::{sanitize_path_display, sanitize_single_line},
    provenance::{ProvenanceVerifier, is_internal_or_unsafe_path},
    query_exec::{
        MAX_QUERY_INSPECTED_ROWS, QueryExecCtx, QueryFilter, append_scope_sql_clauses,
        matches_filters, query_edges, query_files, query_symbols,
    },
    schema::{
        META_ACTIVE_GENERATION_ID, META_LAST_INDEX_RUN, META_LAST_INDEXED_AT, META_PARTIAL_COVERAGE,
    },
    store::{checked_add_usize, checked_i64_from_usize},
};

/// Poll cooperative cancellation every `QUERY_CANCEL_STRIDE` rows during SQL iteration.
pub(super) const QUERY_CANCEL_STRIDE: usize = 32;

/// Authorization scope enforced during read-only queries and live provenance revalidation.
#[derive(Debug, Clone, Copy)]
pub(crate) struct QueryScope<'a> {
    pub(crate) allowed_extensions: &'a [String],
    pub(crate) allow_subdirectories: bool,
    pub(crate) max_file_bytes: usize,
}

impl BeadsCodeGraphStore {
    /// Fetch a single indexed file by workspace-relative path.
    pub fn file(&self, rel_path: &str) -> Result<Option<CodeGraphFile>, CodeGraphError> {
        let normalized = normalize_query_path(rel_path)?;
        self.with_read_conn(|conn| {
            let row = conn
                .query_row(
                    "SELECT id, path, content_hash, size_bytes, mtime_secs, language, indexed_at,
                            run_id, oversized, symbols_truncated, edges_truncated
                     FROM files WHERE path = ?1",
                    params![normalized],
                    map_file_row,
                )
                .optional()?;
            Ok(row)
        })
    }

    /// List all indexed files ordered deterministically by path.
    pub fn files(&self) -> Result<Vec<CodeGraphFile>, CodeGraphError> {
        self.with_read_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, path, content_hash, size_bytes, mtime_secs, language, indexed_at,
                        run_id, oversized, symbols_truncated, edges_truncated
                 FROM files ORDER BY path ASC",
            )?;
            let rows = stmt
                .query_map([], map_file_row)?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
    }

    /// List extracted symbols for a specific workspace-relative file path.
    pub fn symbols_for_file(&self, rel_path: &str) -> Result<Vec<CodeGraphSymbol>, CodeGraphError> {
        let normalized = normalize_query_path(rel_path)?;
        self.with_read_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT f.path, s.name, s.kind, s.line, s.visibility, s.signature
                 FROM symbols s
                 INNER JOIN files f ON f.id = s.file_id
                 WHERE f.path = ?1
                 ORDER BY s.line ASC, s.name ASC",
            )?;
            let rows = stmt
                .query_map(params![normalized], map_symbol_row)?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
    }

    /// List extracted import/module edges for a specific workspace-relative file path.
    pub fn edges_for_file(&self, rel_path: &str) -> Result<Vec<CodeGraphEdge>, CodeGraphError> {
        let normalized = normalize_query_path(rel_path)?;
        self.with_read_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT f.path, e.target, e.resolved_path, e.kind, e.line
                 FROM edges e
                 INNER JOIN files f ON f.id = e.source_file_id
                 WHERE f.path = ?1
                 ORDER BY e.line ASC, e.target ASC",
            )?;
            let rows = stmt
                .query_map(params![normalized], map_edge_row)?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
    }

    /// Inspect a single recorded index run by ID.
    pub fn run(&self, run_id: &str) -> Result<Option<CodeGraphIndexRun>, CodeGraphError> {
        self.with_read_conn(|conn| {
            let row = conn
                .query_row(
                    "SELECT id, started_at, finished_at, heartbeat_at, files_scanned, files_changed,
                            files_removed, files_skipped_mtime, files_skipped_hash, partial_coverage,
                            aborted
                     FROM index_runs WHERE id = ?1",
                    params![run_id],
                    map_run_row,
                )
                .optional()?;
            Ok(row)
        })
    }

    /// List recorded index runs ordered chronologically.
    pub fn runs(&self) -> Result<Vec<CodeGraphIndexRun>, CodeGraphError> {
        self.with_read_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, started_at, finished_at, heartbeat_at, files_scanned, files_changed,
                        files_removed, files_skipped_mtime, files_skipped_hash, partial_coverage,
                        aborted
                 FROM index_runs ORDER BY started_at ASC, id ASC",
            )?;
            let rows = stmt
                .query_map([], map_run_row)?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
    }

    /// List change records emitted during `run_id`.
    pub fn changes(&self, run_id: &str) -> Result<Vec<CodeGraphChange>, CodeGraphError> {
        self.with_read_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT run_id, kind, ref_path, detail_json
                 FROM graph_changes
                 WHERE run_id = ?1
                 ORDER BY id ASC",
            )?;
            let rows = stmt
                .query_map(params![run_id], |row| {
                    let kind_raw: String = row.get(1)?;
                    let ref_raw: String = row.get(2)?;
                    let detail_raw: String = row.get(3)?;
                    Ok(CodeGraphChange {
                        run_id: sanitize_terminal_text(&row.get::<_, String>(0)?),
                        kind: CodeGraphChangeKind::parse(&kind_raw),
                        ref_path: sanitize_path_display(&ref_raw),
                        detail_json: sanitize_terminal_text(&detail_raw),
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
    }

    /// Compute read-only code-graph status counts, optionally filtered by subpath and granted
    /// extensions.
    pub fn status(
        &self,
        subpath: Option<&str>,
        allowed_extensions: &[String],
    ) -> Result<CodeGraphStatusReport, CodeGraphError> {
        self.status_with_scope_and_cancel(
            subpath,
            QueryScope {
                allowed_extensions,
                allow_subdirectories: true,
                max_file_bytes: HARD_MAX_FILE_BYTES,
            },
            &CancelSignal::never(),
        )
    }

    /// Execute a bounded read-only symbol, import/edge, and file lookup against the index.
    pub fn query(
        &self,
        request: &CodeGraphQuery,
        max_results: usize,
        allowed_extensions: &[String],
    ) -> Result<CodeGraphQueryResult, CodeGraphError> {
        self.query_with_scope_and_cancel(
            request,
            max_results,
            QueryScope {
                allowed_extensions,
                allow_subdirectories: true,
                max_file_bytes: HARD_MAX_FILE_BYTES,
            },
            &CancelSignal::never(),
        )
    }

    pub(crate) fn status_with_scope_and_cancel(
        &self,
        subpath: Option<&str>,
        scope: QueryScope<'_>,
        cancel: &CancelSignal,
    ) -> Result<CodeGraphStatusReport, CodeGraphError> {
        check_cancelled(cancel)?;
        let path_prefix = normalize_optional_prefix(subpath)?;
        let confined = self.confined_root();

        self.with_read_conn(|conn| {
            let active_gen = query_meta_raw(conn, META_ACTIVE_GENERATION_ID)?;
            if active_gen
                .as_deref()
                .is_none_or(|val| val.trim().is_empty())
            {
                return Ok(CodeGraphStatusReport {
                    indexed: false,
                    total_files: 0,
                    total_symbols: 0,
                    total_edges: 0,
                    oversized_files: 0,
                    partial_coverage: false,
                    last_indexed_at: None,
                    last_run_id: None,
                    languages: BTreeMap::new(),
                });
            }

            let last_indexed_at = query_meta_raw(conn, META_LAST_INDEXED_AT)?
                .map(|value| sanitize_terminal_text(&value));
            let last_run_id = query_meta_raw(conn, META_LAST_INDEX_RUN)?
                .map(|value| sanitize_terminal_text(&value));
            let partial_coverage =
                query_meta_raw(conn, META_PARTIAL_COVERAGE)?.as_deref() == Some("1");

            let normalized_exts = normalize_allowed_extensions(scope.allowed_extensions);
            if !scope.allowed_extensions.is_empty() && normalized_exts.is_empty() {
                return Ok(CodeGraphStatusReport {
                    indexed: true,
                    total_files: 0,
                    total_symbols: 0,
                    total_edges: 0,
                    oversized_files: 0,
                    partial_coverage,
                    last_indexed_at,
                    last_run_id,
                    languages: BTreeMap::new(),
                });
            }

            let filter = QueryFilter {
                path_prefix: path_prefix.as_deref(),
                prefix_like: path_prefix
                    .as_deref()
                    .map(|prefix| format!("{}/%", escape_sqlite_like(prefix))),
                language_filter: None,
                allowed_extensions: scope.allowed_extensions,
                normalized_extensions: &normalized_exts,
                allow_subdirectories: scope.allow_subdirectories,
            };

            let mut sql = String::from(
                "SELECT f.path, f.language, f.size_bytes, f.oversized,
                        (SELECT COUNT(*) FROM symbols s WHERE s.file_id = f.id) AS sym_count,
                        (SELECT COUNT(*) FROM edges e WHERE e.source_file_id = f.id) AS edge_count
                 FROM files f
                 WHERE 1 = 1",
            );
            let mut params_vec: Vec<SqlValue> = Vec::new();
            append_scope_sql_clauses(&mut sql, &mut params_vec, &filter);
            let status_limit =
                checked_i64_from_usize(HARD_MAX_FILES.saturating_add(1), "status.limit")?;
            sql.push_str(" ORDER BY f.path ASC LIMIT ?");
            params_vec.push(SqlValue::Integer(status_limit));

            let mut prepared = conn.prepare(&sql)?;
            let mut rows = prepared.query(params_from_iter(params_vec.iter()))?;

            let max_file_bytes_u64 = u64::try_from(scope.max_file_bytes).unwrap_or(u64::MAX);
            let mut total_files = 0_usize;
            let mut total_symbols = 0_usize;
            let mut total_edges = 0_usize;
            let mut oversized_files = 0_usize;
            let mut languages: BTreeMap<String, usize> = BTreeMap::new();
            let mut seen_rows = 0_usize;

            while let Some(row) = rows.next()? {
                if seen_rows.is_multiple_of(QUERY_CANCEL_STRIDE) {
                    check_cancelled(cancel)?;
                }
                seen_rows = seen_rows.saturating_add(1);

                let raw_path: String = row.get(0)?;
                let lang: String = row.get(1)?;
                let cached_size = u64::try_from(row.get::<_, i64>(2)?).unwrap_or(0);
                let oversized = row.get::<_, i64>(3)? != 0;
                let sym_count = usize::try_from(row.get::<_, i64>(4)?).unwrap_or(0);
                let edge_count = usize::try_from(row.get::<_, i64>(5)?).unwrap_or(0);

                if is_internal_or_unsafe_path(&raw_path)
                    || !matches_filters(&raw_path, &lang, &filter)
                {
                    continue;
                }
                let Ok(entry_info) = confined.stat_entry(&raw_path) else {
                    continue;
                };
                if entry_info.kind != EntryKind::File {
                    continue;
                }
                let live_size = entry_info.size_bytes.unwrap_or(0);
                if live_size != cached_size {
                    continue;
                }
                if !oversized && live_size > max_file_bytes_u64 {
                    continue;
                }

                total_files = checked_add_usize(total_files, 1, "status.total_files")?;
                total_symbols =
                    checked_add_usize(total_symbols, sym_count, "status.total_symbols")?;
                total_edges = checked_add_usize(total_edges, edge_count, "status.total_edges")?;
                if oversized {
                    oversized_files =
                        checked_add_usize(oversized_files, 1, "status.oversized_files")?;
                }
                let safe_lang = sanitize_single_line(&lang, 32);
                let entry = languages.entry(safe_lang).or_insert(0);
                *entry = checked_add_usize(*entry, 1, "status.language_count")?;
            }

            Ok(CodeGraphStatusReport {
                indexed: true,
                total_files,
                total_symbols,
                total_edges,
                oversized_files,
                partial_coverage,
                last_indexed_at,
                last_run_id,
                languages,
            })
        })
    }

    pub(crate) fn query_with_scope_and_cancel(
        &self,
        request: &CodeGraphQuery,
        max_results: usize,
        scope: QueryScope<'_>,
        cancel: &CancelSignal,
    ) -> Result<CodeGraphQueryResult, CodeGraphError> {
        check_cancelled(cancel)?;
        let trimmed_query = request.query.trim();
        if trimmed_query.len() > MAX_QUERY_LEN {
            return Err(CodeGraphError::InvalidConfig(format!(
                "query length {} exceeds cap {MAX_QUERY_LEN}",
                trimmed_query.len()
            )));
        }
        let hard_cap = max_results.clamp(1, HARD_MAX_QUERY_RESULTS);
        let limit = request
            .limit
            .map_or(hard_cap, |requested| requested.clamp(1, hard_cap));
        let path_prefix = normalize_optional_prefix(request.path_prefix.as_deref())?;
        let language_filter = request
            .language
            .as_deref()
            .map(str::trim)
            .filter(|lang| !lang.is_empty())
            .map(str::to_ascii_lowercase);

        let confined = self.confined_root();
        self.with_read_conn(|conn| {
            let active_gen = query_meta_raw(conn, META_ACTIVE_GENERATION_ID)?;
            if active_gen
                .as_deref()
                .is_none_or(|val| val.trim().is_empty())
            {
                return Ok(CodeGraphQueryResult {
                    indexed: false,
                    query: sanitize_single_line(trimmed_query, MAX_QUERY_LEN),
                    kind: request.kind,
                    files: Vec::new(),
                    symbols: Vec::new(),
                    edges: Vec::new(),
                    truncated: false,
                });
            }

            let normalized_exts = normalize_allowed_extensions(scope.allowed_extensions);
            if !scope.allowed_extensions.is_empty() && normalized_exts.is_empty() {
                return Ok(CodeGraphQueryResult {
                    indexed: true,
                    query: sanitize_single_line(trimmed_query, MAX_QUERY_LEN),
                    kind: request.kind,
                    files: Vec::new(),
                    symbols: Vec::new(),
                    edges: Vec::new(),
                    truncated: false,
                });
            }

            let like_pattern = format!(
                "%{}%",
                escape_sqlite_like(&trimmed_query.to_ascii_lowercase())
            );
            let filter = QueryFilter {
                path_prefix: path_prefix.as_deref(),
                prefix_like: path_prefix
                    .as_deref()
                    .map(|prefix| format!("{}/%", escape_sqlite_like(prefix))),
                language_filter: language_filter.as_deref(),
                allowed_extensions: scope.allowed_extensions,
                normalized_extensions: &normalized_exts,
                allow_subdirectories: scope.allow_subdirectories,
            };

            let mut exec = QueryExecCtx {
                conn,
                like_pattern: &like_pattern,
                filter: &filter,
                inspected_budget: MAX_QUERY_INSPECTED_ROWS,
                verifier: ProvenanceVerifier::new(confined, scope.max_file_bytes),
                cancel,
            };
            let mut remaining = limit;
            let mut truncated = false;
            let mut symbols = Vec::new();
            let mut edges = Vec::new();
            let mut files = Vec::new();

            if matches!(
                request.kind,
                CodeGraphQueryKind::All | CodeGraphQueryKind::Symbol
            ) && remaining > 0
            {
                let (found, was_truncated) = query_symbols(&mut exec, trimmed_query, remaining)?;
                remaining = remaining.saturating_sub(found.len());
                truncated |= was_truncated;
                symbols = found;
            }

            if matches!(
                request.kind,
                CodeGraphQueryKind::All | CodeGraphQueryKind::Import
            ) {
                if remaining > 0 {
                    let (found, was_truncated) = query_edges(&mut exec, remaining)?;
                    remaining = remaining.saturating_sub(found.len());
                    truncated |= was_truncated;
                    edges = found;
                } else if !truncated {
                    let (probe, probe_truncated) = query_edges(&mut exec, 1)?;
                    if !probe.is_empty() || probe_truncated {
                        truncated = true;
                    }
                }
            }

            if matches!(
                request.kind,
                CodeGraphQueryKind::All | CodeGraphQueryKind::File
            ) {
                if remaining > 0 {
                    let (found, was_truncated) = query_files(&mut exec, remaining)?;
                    truncated |= was_truncated;
                    files = found;
                } else if !truncated {
                    let (probe, probe_truncated) = query_files(&mut exec, 1)?;
                    if !probe.is_empty() || probe_truncated {
                        truncated = true;
                    }
                }
            }

            Ok(CodeGraphQueryResult {
                indexed: true,
                query: sanitize_single_line(trimmed_query, MAX_QUERY_LEN),
                kind: request.kind,
                files,
                symbols,
                edges,
                truncated,
            })
        })
    }
}

pub(super) fn map_file_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<CodeGraphFile> {
    let raw_path: String = row.get(1)?;
    let hash: Option<String> = row.get(2)?;
    let lang: String = row.get(5)?;
    let indexed_at: String = row.get(6)?;
    let run_id: String = row.get(7)?;
    Ok(CodeGraphFile {
        id: row.get(0)?,
        path: sanitize_path_display(&raw_path),
        content_hash: hash.map(|value| sanitize_terminal_text(&value)),
        size_bytes: u64::try_from(row.get::<_, i64>(3)?).unwrap_or(0),
        mtime_secs: u64::try_from(row.get::<_, i64>(4)?).unwrap_or(0),
        language: sanitize_single_line(&lang, 32),
        indexed_at: sanitize_terminal_text(&indexed_at),
        run_id: sanitize_terminal_text(&run_id),
        oversized: row.get::<_, i64>(8)? != 0,
        symbols_truncated: row.get::<_, i64>(9)? != 0,
        edges_truncated: row.get::<_, i64>(10)? != 0,
    })
}

fn map_symbol_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<CodeGraphSymbol> {
    let kind_raw: String = row.get(2)?;
    Ok(CodeGraphSymbol {
        file_path: sanitize_path_display(&row.get::<_, String>(0)?),
        name: sanitize_single_line(&row.get::<_, String>(1)?, 256),
        kind: CodeGraphSymbolKind::parse(&kind_raw),
        line: usize::try_from(row.get::<_, i64>(3)?).unwrap_or(0),
        visibility: sanitize_single_line(&row.get::<_, String>(4)?, 32),
        signature: sanitize_single_line(&row.get::<_, String>(5)?, 256),
    })
}

fn map_edge_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<CodeGraphEdge> {
    let resolved: Option<String> = row.get(2)?;
    let kind_raw: String = row.get(3)?;
    Ok(CodeGraphEdge {
        source_path: sanitize_path_display(&row.get::<_, String>(0)?),
        target: sanitize_single_line(&row.get::<_, String>(1)?, 512),
        resolved_path: resolved.map(|value| sanitize_path_display(&value)),
        kind: CodeGraphEdgeKind::parse(&kind_raw),
        line: usize::try_from(row.get::<_, i64>(4)?).unwrap_or(0),
    })
}

fn map_run_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<CodeGraphIndexRun> {
    let finished_at: Option<String> = row.get(2)?;
    Ok(CodeGraphIndexRun {
        id: sanitize_terminal_text(&row.get::<_, String>(0)?),
        started_at: sanitize_terminal_text(&row.get::<_, String>(1)?),
        finished_at: finished_at.map(|value| sanitize_terminal_text(&value)),
        heartbeat_at: sanitize_terminal_text(&row.get::<_, String>(3)?),
        files_scanned: usize::try_from(row.get::<_, i64>(4)?).unwrap_or(0),
        files_changed: usize::try_from(row.get::<_, i64>(5)?).unwrap_or(0),
        files_removed: usize::try_from(row.get::<_, i64>(6)?).unwrap_or(0),
        files_skipped_mtime: usize::try_from(row.get::<_, i64>(7)?).unwrap_or(0),
        files_skipped_hash: usize::try_from(row.get::<_, i64>(8)?).unwrap_or(0),
        partial_coverage: row.get::<_, i64>(9)? != 0,
        aborted: row.get::<_, i64>(10)? != 0,
    })
}

fn query_meta_raw(conn: &Connection, key: &str) -> Result<Option<String>, CodeGraphError> {
    let value = conn
        .query_row(
            "SELECT value FROM graph_meta WHERE key = ?1",
            params![key],
            |row| row.get::<_, String>(0),
        )
        .optional()?;
    Ok(value)
}

fn normalize_allowed_extensions(allowed_extensions: &[String]) -> Vec<String> {
    let mut out: Vec<String> = allowed_extensions
        .iter()
        .filter_map(|raw| {
            let trimmed = raw.trim();
            let stripped = trimmed.strip_prefix('.').unwrap_or(trimmed);
            (!stripped.is_empty()).then(|| stripped.to_ascii_lowercase())
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

fn normalize_query_path(raw: &str) -> Result<String, CodeGraphError> {
    let parsed = RelativeResourcePath::parse(raw.trim()).map_err(|err| {
        CodeGraphError::InvalidPath(format!(
            "invalid graph path `{}`: {err}",
            sanitize_terminal_text(raw)
        ))
    })?;
    if parsed.is_root() {
        return Err(CodeGraphError::InvalidPath(
            "graph file path must not be empty".into(),
        ));
    }
    Ok(parsed.as_str().to_owned())
}

fn normalize_optional_prefix(raw: Option<&str>) -> Result<Option<String>, CodeGraphError> {
    match raw.map(str::trim) {
        None | Some("") => Ok(None),
        Some(value) => {
            let parsed = RelativeResourcePath::parse(value).map_err(|err| {
                CodeGraphError::InvalidPath(format!(
                    "invalid path prefix `{}`: {err}",
                    sanitize_terminal_text(value)
                ))
            })?;
            Ok((!parsed.is_root()).then(|| parsed.as_str().to_owned()))
        }
    }
}

fn escape_sqlite_like(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if matches!(ch, '\\' | '%' | '_') {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

fn check_cancelled(cancel: &CancelSignal) -> Result<(), CodeGraphError> {
    if cancel.is_cancelled() {
        return Err(CodeGraphError::Cancelled);
    }
    Ok(())
}
