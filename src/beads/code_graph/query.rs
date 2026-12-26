//! Read-only status, file, symbol, edge, and run queries for [`BeadsCodeGraphStore`].

use std::collections::BTreeMap;

use oms_contracts::RelativeResourcePath;
use oms_sdk::sanitize_terminal_text;
use rusqlite::{Connection, OptionalExtension, params};

use crate::beads::code_graph::{
    BeadsCodeGraphStore, CodeGraphChange, CodeGraphChangeKind, CodeGraphEdge, CodeGraphEdgeKind,
    CodeGraphError, CodeGraphFile, CodeGraphIndexRun, CodeGraphQuery, CodeGraphQueryKind,
    CodeGraphQueryResult, CodeGraphStatusReport, CodeGraphSymbol, CodeGraphSymbolKind,
    HARD_MAX_QUERY_RESULTS, MAX_QUERY_LEN,
    capability::path_matches_allowed_extensions,
    extract::{sanitize_path_display, sanitize_single_line},
    store::{checked_add_usize, checked_i64_from_usize},
};

impl BeadsCodeGraphStore {
    /// Fetch a single indexed file by workspace-relative path.
    pub fn file(&self, rel_path: &str) -> Result<Option<CodeGraphFile>, CodeGraphError> {
        let normalized = normalize_query_path(rel_path)?;
        let guard = self.lock_conn()?;
        let row = guard
            .query_row(
                "SELECT id, path, content_hash, size_bytes, mtime_secs, language, indexed_at,
                        run_id, oversized, symbols_truncated, edges_truncated
                 FROM files WHERE path = ?1",
                params![normalized],
                map_file_row,
            )
            .optional()?;
        Ok(row)
    }

    /// List all indexed files ordered deterministically by path.
    pub fn files(&self) -> Result<Vec<CodeGraphFile>, CodeGraphError> {
        let guard = self.lock_conn()?;
        let mut stmt = guard.prepare(
            "SELECT id, path, content_hash, size_bytes, mtime_secs, language, indexed_at,
                    run_id, oversized, symbols_truncated, edges_truncated
             FROM files ORDER BY path ASC",
        )?;
        let rows = stmt
            .query_map([], map_file_row)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// List extracted symbols for a specific workspace-relative file path.
    pub fn symbols_for_file(&self, rel_path: &str) -> Result<Vec<CodeGraphSymbol>, CodeGraphError> {
        let normalized = normalize_query_path(rel_path)?;
        let guard = self.lock_conn()?;
        let mut stmt = guard.prepare(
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
    }

    /// List extracted import/module edges for a specific workspace-relative file path.
    pub fn edges_for_file(&self, rel_path: &str) -> Result<Vec<CodeGraphEdge>, CodeGraphError> {
        let normalized = normalize_query_path(rel_path)?;
        let guard = self.lock_conn()?;
        let mut stmt = guard.prepare(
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
    }

    /// Inspect a single recorded index run by ID.
    pub fn run(&self, run_id: &str) -> Result<Option<CodeGraphIndexRun>, CodeGraphError> {
        let guard = self.lock_conn()?;
        let row = guard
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
    }

    /// List recorded index runs ordered chronologically.
    pub fn runs(&self) -> Result<Vec<CodeGraphIndexRun>, CodeGraphError> {
        let guard = self.lock_conn()?;
        let mut stmt = guard.prepare(
            "SELECT id, started_at, finished_at, heartbeat_at, files_scanned, files_changed,
                    files_removed, files_skipped_mtime, files_skipped_hash, partial_coverage,
                    aborted
             FROM index_runs ORDER BY started_at ASC, id ASC",
        )?;
        let rows = stmt
            .query_map([], map_run_row)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// List change records emitted during `run_id`.
    pub fn changes(&self, run_id: &str) -> Result<Vec<CodeGraphChange>, CodeGraphError> {
        let guard = self.lock_conn()?;
        let mut stmt = guard.prepare(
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
    }

    /// Compute read-only code-graph status counts, optionally filtered by subpath and granted
    /// extensions.
    pub fn status(
        &self,
        subpath: Option<&str>,
        allowed_extensions: &[String],
    ) -> Result<CodeGraphStatusReport, CodeGraphError> {
        let path_prefix = normalize_optional_prefix(subpath)?;
        let guard = self.lock_conn()?;

        let mut stmt = guard.prepare(
            "SELECT f.path, f.language, f.oversized,
                    (SELECT COUNT(*) FROM symbols s WHERE s.file_id = f.id) AS sym_count,
                    (SELECT COUNT(*) FROM edges e WHERE e.source_file_id = f.id) AS edge_count
             FROM files f
             WHERE (?1 IS NULL OR f.path = ?1 OR f.path LIKE ?2 ESCAPE '\\')
             ORDER BY f.path ASC",
        )?;
        let prefix_like = path_prefix
            .as_deref()
            .map(|prefix| format!("{}/%", escape_sqlite_like(prefix)));
        let mut rows = stmt.query(params![path_prefix, prefix_like])?;

        let mut total_files = 0_usize;
        let mut total_symbols = 0_usize;
        let mut total_edges = 0_usize;
        let mut oversized_files = 0_usize;
        let mut languages: BTreeMap<String, usize> = BTreeMap::new();

        while let Some(row) = rows.next()? {
            let raw_path: String = row.get(0)?;
            let lang: String = row.get(1)?;
            let oversized = row.get::<_, i64>(2)? != 0;
            let sym_count = usize::try_from(row.get::<_, i64>(3)?).unwrap_or(0);
            let edge_count = usize::try_from(row.get::<_, i64>(4)?).unwrap_or(0);
            if !path_within_filter(&raw_path, path_prefix.as_deref(), true, allowed_extensions) {
                continue;
            }
            total_files = checked_add_usize(total_files, 1, "status.total_files")?;
            total_symbols = checked_add_usize(total_symbols, sym_count, "status.total_symbols")?;
            total_edges = checked_add_usize(total_edges, edge_count, "status.total_edges")?;
            if oversized {
                oversized_files = checked_add_usize(oversized_files, 1, "status.oversized_files")?;
            }
            let safe_lang = sanitize_single_line(&lang, 32);
            let entry = languages.entry(safe_lang).or_insert(0);
            *entry = checked_add_usize(*entry, 1, "status.language_count")?;
        }

        let last_indexed_at =
            query_meta_raw(&guard, "last_indexed_at")?.map(|value| sanitize_terminal_text(&value));
        let last_run_id =
            query_meta_raw(&guard, "last_index_run")?.map(|value| sanitize_terminal_text(&value));
        let partial_coverage = query_meta_raw(&guard, "partial_coverage")?.as_deref() == Some("1");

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
    }

    /// Execute a bounded read-only symbol, import/edge, and file lookup against the index.
    pub fn query(
        &self,
        request: &CodeGraphQuery,
        max_results: usize,
        allowed_extensions: &[String],
    ) -> Result<CodeGraphQueryResult, CodeGraphError> {
        self.query_with_scope(request, max_results, allowed_extensions, true)
    }

    pub(crate) fn status_with_scope(
        &self,
        subpath: Option<&str>,
        allowed_extensions: &[String],
        allow_subdirectories: bool,
    ) -> Result<CodeGraphStatusReport, CodeGraphError> {
        if allow_subdirectories {
            return self.status(subpath, allowed_extensions);
        }
        let path_prefix = normalize_optional_prefix(subpath)?;
        let guard = self.lock_conn()?;
        let mut stmt = guard.prepare(
            "SELECT f.path, f.language, f.oversized,
                    (SELECT COUNT(*) FROM symbols s WHERE s.file_id = f.id) AS sym_count,
                    (SELECT COUNT(*) FROM edges e WHERE e.source_file_id = f.id) AS edge_count
             FROM files f
             WHERE (?1 IS NULL OR f.path = ?1 OR f.path LIKE ?2 ESCAPE '\\')
             ORDER BY f.path ASC",
        )?;
        let prefix_like = path_prefix
            .as_deref()
            .map(|prefix| format!("{}/%", escape_sqlite_like(prefix)));
        let mut rows = stmt.query(params![path_prefix, prefix_like])?;

        let mut total_files = 0_usize;
        let mut total_symbols = 0_usize;
        let mut total_edges = 0_usize;
        let mut oversized_files = 0_usize;
        let mut languages: BTreeMap<String, usize> = BTreeMap::new();

        while let Some(row) = rows.next()? {
            let raw_path: String = row.get(0)?;
            let lang: String = row.get(1)?;
            let oversized = row.get::<_, i64>(2)? != 0;
            let sym_count = usize::try_from(row.get::<_, i64>(3)?).unwrap_or(0);
            let edge_count = usize::try_from(row.get::<_, i64>(4)?).unwrap_or(0);
            if !path_within_filter(&raw_path, path_prefix.as_deref(), false, allowed_extensions) {
                continue;
            }
            total_files = checked_add_usize(total_files, 1, "status.total_files")?;
            total_symbols = checked_add_usize(total_symbols, sym_count, "status.total_symbols")?;
            total_edges = checked_add_usize(total_edges, edge_count, "status.total_edges")?;
            if oversized {
                oversized_files = checked_add_usize(oversized_files, 1, "status.oversized_files")?;
            }
            let safe_lang = sanitize_single_line(&lang, 32);
            let entry = languages.entry(safe_lang).or_insert(0);
            *entry = checked_add_usize(*entry, 1, "status.language_count")?;
        }

        let last_indexed_at =
            query_meta_raw(&guard, "last_indexed_at")?.map(|value| sanitize_terminal_text(&value));
        let last_run_id =
            query_meta_raw(&guard, "last_index_run")?.map(|value| sanitize_terminal_text(&value));
        let partial_coverage = query_meta_raw(&guard, "partial_coverage")?.as_deref() == Some("1");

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
    }

    pub(crate) fn query_with_scope(
        &self,
        request: &CodeGraphQuery,
        max_results: usize,
        allowed_extensions: &[String],
        allow_subdirectories: bool,
    ) -> Result<CodeGraphQueryResult, CodeGraphError> {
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

        let guard = self.lock_conn()?;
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
            allowed_extensions,
            allow_subdirectories,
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
            let (found, was_truncated) =
                query_symbols(&guard, &like_pattern, trimmed_query, &filter, remaining)?;
            remaining = remaining.saturating_sub(found.len());
            truncated |= was_truncated;
            symbols = found;
        }

        if matches!(
            request.kind,
            CodeGraphQueryKind::All | CodeGraphQueryKind::Import
        ) {
            if remaining > 0 {
                let (found, was_truncated) =
                    query_edges(&guard, &like_pattern, &filter, remaining)?;
                remaining = remaining.saturating_sub(found.len());
                truncated |= was_truncated;
                edges = found;
            } else if !truncated {
                let (probe, _) = query_edges(&guard, &like_pattern, &filter, 1)?;
                if !probe.is_empty() {
                    truncated = true;
                }
            }
        }

        if matches!(
            request.kind,
            CodeGraphQueryKind::All | CodeGraphQueryKind::File
        ) {
            if remaining > 0 {
                let (found, was_truncated) =
                    query_files(&guard, &like_pattern, &filter, remaining)?;
                truncated |= was_truncated;
                files = found;
            } else if !truncated {
                let (probe, _) = query_files(&guard, &like_pattern, &filter, 1)?;
                if !probe.is_empty() {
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
    }
}

struct QueryFilter<'a> {
    path_prefix: Option<&'a str>,
    prefix_like: Option<String>,
    language_filter: Option<&'a str>,
    allowed_extensions: &'a [String],
    allow_subdirectories: bool,
}

impl QueryFilter<'_> {
    const fn has_post_filter(&self) -> bool {
        !self.allowed_extensions.is_empty() || !self.allow_subdirectories
    }
}

fn query_symbols(
    conn: &Connection,
    like_pattern: &str,
    raw_query: &str,
    filter: &QueryFilter<'_>,
    limit: usize,
) -> Result<(Vec<CodeGraphSymbol>, bool), CodeGraphError> {
    let sql_limit = if filter.has_post_filter() {
        -1_i64
    } else {
        checked_i64_from_usize(limit.saturating_add(1), "query.symbols.limit")?
    };
    let mut stmt = conn.prepare(
        "SELECT f.path, f.language, s.name, s.kind, s.line, s.visibility, s.signature
         FROM symbols s
         INNER JOIN files f ON f.id = s.file_id
         WHERE (?1 = '%%' OR lower(s.name) LIKE ?1 ESCAPE '\\' OR lower(s.signature) LIKE ?1 ESCAPE '\\')
           AND (?3 IS NULL OR f.path = ?3 OR f.path LIKE ?4 ESCAPE '\\')
           AND (?5 IS NULL OR lower(f.language) = lower(?5))
         ORDER BY CASE WHEN lower(s.name) = lower(?2) THEN 0 ELSE 1 END ASC,
                  s.name ASC, f.path ASC, s.line ASC
         LIMIT ?6",
    )?;
    let mut rows = stmt.query(params![
        like_pattern,
        raw_query,
        filter.path_prefix,
        filter.prefix_like,
        filter.language_filter,
        sql_limit,
    ])?;
    let mut out = Vec::with_capacity(limit.min(64));
    let mut truncated = false;
    while let Some(row) = rows.next()? {
        let raw_path: String = row.get(0)?;
        let lang: String = row.get(1)?;
        if !matches_filters(&raw_path, &lang, filter) {
            continue;
        }
        if out.len() >= limit {
            truncated = true;
            break;
        }
        let kind_raw: String = row.get(3)?;
        out.push(CodeGraphSymbol {
            file_path: sanitize_path_display(&raw_path),
            name: sanitize_single_line(&row.get::<_, String>(2)?, 256),
            kind: CodeGraphSymbolKind::parse(&kind_raw),
            line: usize::try_from(row.get::<_, i64>(4)?).unwrap_or(0),
            visibility: sanitize_single_line(&row.get::<_, String>(5)?, 32),
            signature: sanitize_single_line(&row.get::<_, String>(6)?, 256),
        });
    }
    Ok((out, truncated))
}

fn query_edges(
    conn: &Connection,
    like_pattern: &str,
    filter: &QueryFilter<'_>,
    limit: usize,
) -> Result<(Vec<CodeGraphEdge>, bool), CodeGraphError> {
    let sql_limit = if filter.has_post_filter() {
        -1_i64
    } else {
        checked_i64_from_usize(limit.saturating_add(1), "query.edges.limit")?
    };
    let mut stmt = conn.prepare(
        "SELECT f.path, f.language, e.target, e.resolved_path, e.kind, e.line
         FROM edges e
         INNER JOIN files f ON f.id = e.source_file_id
         WHERE (?1 = '%%'
                OR lower(e.target) LIKE ?1 ESCAPE '\\'
                OR lower(COALESCE(e.resolved_path, '')) LIKE ?1 ESCAPE '\\'
                OR lower(f.path) LIKE ?1 ESCAPE '\\')
           AND (?2 IS NULL OR f.path = ?2 OR f.path LIKE ?3 ESCAPE '\\')
           AND (?4 IS NULL OR lower(f.language) = lower(?4))
         ORDER BY f.path ASC, e.line ASC, e.target ASC
         LIMIT ?5",
    )?;
    let mut rows = stmt.query(params![
        like_pattern,
        filter.path_prefix,
        filter.prefix_like,
        filter.language_filter,
        sql_limit,
    ])?;
    let mut out = Vec::with_capacity(limit.min(64));
    let mut truncated = false;
    while let Some(row) = rows.next()? {
        let raw_path: String = row.get(0)?;
        let lang: String = row.get(1)?;
        if !matches_filters(&raw_path, &lang, filter) {
            continue;
        }
        if out.len() >= limit {
            truncated = true;
            break;
        }
        let resolved: Option<String> = row.get(3)?;
        let kind_raw: String = row.get(4)?;
        out.push(CodeGraphEdge {
            source_path: sanitize_path_display(&raw_path),
            target: sanitize_single_line(&row.get::<_, String>(2)?, 512),
            resolved_path: resolved.map(|value| sanitize_path_display(&value)),
            kind: CodeGraphEdgeKind::parse(&kind_raw),
            line: usize::try_from(row.get::<_, i64>(5)?).unwrap_or(0),
        });
    }
    Ok((out, truncated))
}

fn query_files(
    conn: &Connection,
    like_pattern: &str,
    filter: &QueryFilter<'_>,
    limit: usize,
) -> Result<(Vec<CodeGraphFile>, bool), CodeGraphError> {
    let sql_limit = if filter.has_post_filter() {
        -1_i64
    } else {
        checked_i64_from_usize(limit.saturating_add(1), "query.files.limit")?
    };
    let mut stmt = conn.prepare(
        "SELECT id, path, content_hash, size_bytes, mtime_secs, language, indexed_at,
                run_id, oversized, symbols_truncated, edges_truncated
         FROM files
         WHERE (?1 = '%%'
                OR lower(path) LIKE ?1 ESCAPE '\\'
                OR lower(language) LIKE ?1 ESCAPE '\\')
           AND (?2 IS NULL OR path = ?2 OR path LIKE ?3 ESCAPE '\\')
           AND (?4 IS NULL OR lower(language) = lower(?4))
         ORDER BY path ASC
         LIMIT ?5",
    )?;
    let mut rows = stmt.query(params![
        like_pattern,
        filter.path_prefix,
        filter.prefix_like,
        filter.language_filter,
        sql_limit,
    ])?;
    let mut out = Vec::with_capacity(limit.min(64));
    let mut truncated = false;
    while let Some(row) = rows.next()? {
        let raw_path: String = row.get(1)?;
        let lang: String = row.get(5)?;
        if !matches_filters(&raw_path, &lang, filter) {
            continue;
        }
        if out.len() >= limit {
            truncated = true;
            break;
        }
        out.push(map_file_row(row)?);
    }
    Ok((out, truncated))
}

fn map_file_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<CodeGraphFile> {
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

fn matches_filters(raw_path: &str, lang: &str, filter: &QueryFilter<'_>) -> bool {
    if !path_within_filter(
        raw_path,
        filter.path_prefix,
        filter.allow_subdirectories,
        filter.allowed_extensions,
    ) {
        return false;
    }
    if let Some(required_lang) = filter.language_filter {
        if !lang.eq_ignore_ascii_case(required_lang) {
            return false;
        }
    }
    true
}

fn path_within_filter(
    raw_path: &str,
    path_prefix: Option<&str>,
    allow_subdirectories: bool,
    allowed_extensions: &[String],
) -> bool {
    let rel_below = match path_prefix {
        None => raw_path,
        Some(prefix) => {
            if raw_path == prefix {
                ""
            } else if let Some(rest) = raw_path
                .strip_prefix(prefix)
                .and_then(|tail| tail.strip_prefix('/'))
            {
                rest
            } else {
                return false;
            }
        }
    };
    if !allow_subdirectories && rel_below.contains('/') {
        return false;
    }
    path_matches_allowed_extensions(raw_path, allowed_extensions)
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
