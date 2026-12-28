//! Bounded SQL paging executors (`LIMIT ? OFFSET ?`, never `LIMIT -1`) and SQL-pushed scope
//! filters for [`BeadsCodeGraphStore`](super::BeadsCodeGraphStore) queries.

use oms_sdk::CancelSignal;
use rusqlite::{Connection, params_from_iter, types::Value as SqlValue};

use crate::beads::code_graph::{
    CodeGraphEdge, CodeGraphEdgeKind, CodeGraphError, CodeGraphFile, CodeGraphSymbol,
    CodeGraphSymbolKind,
    capability::path_matches_allowed_extensions,
    extract::{sanitize_path_display, sanitize_single_line},
    provenance::{CachedFileHeader, ProvenanceVerifier, is_internal_or_unsafe_path},
    query::{QUERY_CANCEL_STRIDE, map_file_row},
    store::checked_i64_from_usize,
};

/// Maximum rows fetched from SQLite per bounded page (NEVER `LIMIT -1`, `CS-37`).
pub(super) const QUERY_PAGE_SIZE: usize = 256;

/// Hard upper bound on total rows inspected across all pages of a single query call (`CS-37`).
pub(super) const MAX_QUERY_INSPECTED_ROWS: usize = 8_192;

/// Maximum normalized extension filters pushed directly into SQL `IN (...)`.
const MAX_SQL_EXTENSION_FILTERS: usize = 256;

pub(super) struct QueryFilter<'a> {
    pub(super) path_prefix: Option<&'a str>,
    pub(super) prefix_like: Option<String>,
    pub(super) language_filter: Option<&'a str>,
    pub(super) allowed_extensions: &'a [String],
    pub(super) normalized_extensions: &'a [String],
    pub(super) allow_subdirectories: bool,
}

pub(super) struct QueryExecCtx<'a> {
    pub(super) conn: &'a Connection,
    pub(super) like_pattern: &'a str,
    pub(super) filter: &'a QueryFilter<'a>,
    pub(super) inspected_budget: usize,
    pub(super) verifier: ProvenanceVerifier<'a>,
    pub(super) cancel: &'a CancelSignal,
}

pub(super) fn query_symbols(
    exec: &mut QueryExecCtx<'_>,
    raw_query: &str,
    limit: usize,
) -> Result<(Vec<CodeGraphSymbol>, bool), CodeGraphError> {
    let mut sql = String::from(
        "SELECT f.path, f.language, f.content_hash, f.size_bytes, f.oversized,
                s.name, s.kind, s.line, s.visibility, s.signature
         FROM symbols s
         INNER JOIN files f ON f.id = s.file_id
         WHERE (? = '%%' OR lower(s.name) LIKE ? ESCAPE '\\' OR lower(s.signature) LIKE ? ESCAPE '\\')",
    );
    let mut base_params: Vec<SqlValue> = vec![
        SqlValue::Text(exec.like_pattern.to_owned()),
        SqlValue::Text(exec.like_pattern.to_owned()),
        SqlValue::Text(exec.like_pattern.to_owned()),
    ];
    append_scope_sql_clauses(&mut sql, &mut base_params, exec.filter);
    sql.push_str(
        " ORDER BY CASE WHEN lower(s.name) = lower(?) THEN 0 ELSE 1 END ASC,
                   s.name ASC, f.path ASC, s.line ASC
          LIMIT ? OFFSET ?",
    );
    base_params.push(SqlValue::Text(raw_query.to_owned()));

    let mut stmt = exec.conn.prepare(&sql)?;
    let mut out = Vec::with_capacity(limit.min(64));
    let mut truncated = false;
    let mut offset = 0_usize;
    let mut skip_ramp = 32_usize;

    while !truncated && exec.inspected_budget > 0 {
        check_cancelled(exec.cancel)?;
        let needed = limit.saturating_sub(out.len()).saturating_add(1);
        let desired = if offset == 0 {
            needed
        } else {
            let step = needed.max(skip_ramp);
            skip_ramp = skip_ramp.saturating_mul(2).min(QUERY_PAGE_SIZE);
            step
        };
        let page_limit = desired.min(QUERY_PAGE_SIZE).min(exec.inspected_budget);
        if page_limit == 0 {
            truncated = true;
            break;
        }
        let mut page_params = base_params.clone();
        page_params.push(SqlValue::Integer(checked_i64_from_usize(
            page_limit,
            "query.symbols.page_limit",
        )?));
        page_params.push(SqlValue::Integer(checked_i64_from_usize(
            offset,
            "query.symbols.offset",
        )?));

        let mut rows = stmt.query(params_from_iter(page_params.iter()))?;
        let mut fetched = 0_usize;

        while let Some(row) = rows.next()? {
            if fetched.is_multiple_of(QUERY_CANCEL_STRIDE) {
                check_cancelled(exec.cancel)?;
            }
            fetched = fetched.saturating_add(1);
            exec.inspected_budget = exec.inspected_budget.saturating_sub(1);

            let raw_path: String = row.get(0)?;
            let lang: String = row.get(1)?;
            let cached_hash: Option<String> = row.get(2)?;
            let cached_size = u64::try_from(row.get::<_, i64>(3)?).unwrap_or(0);
            let cached_oversized = row.get::<_, i64>(4)? != 0;
            if is_internal_or_unsafe_path(&raw_path)
                || !matches_filters(&raw_path, &lang, exec.filter)
            {
                continue;
            }
            let kind_raw: String = row.get(6)?;
            let candidate = CodeGraphSymbol {
                file_path: sanitize_path_display(&raw_path),
                name: sanitize_single_line(&row.get::<_, String>(5)?, 256),
                kind: CodeGraphSymbolKind::parse(&kind_raw),
                line: usize::try_from(row.get::<_, i64>(7)?).unwrap_or(0),
                visibility: sanitize_single_line(&row.get::<_, String>(8)?, 32),
                signature: sanitize_single_line(&row.get::<_, String>(9)?, 256),
            };
            let header = CachedFileHeader {
                raw_path: &raw_path,
                language: &lang,
                content_hash: cached_hash.as_deref(),
                size_bytes: cached_size,
                oversized: cached_oversized,
            };
            if !exec
                .verifier
                .verify_symbol(&header, &candidate, exec.cancel)?
            {
                continue;
            }
            if out.len() >= limit {
                truncated = true;
                break;
            }
            out.push(candidate);
        }

        if fetched < page_limit {
            break;
        }
        offset = offset.saturating_add(fetched);
        if exec.inspected_budget == 0 && !truncated {
            truncated = true;
        }
    }

    Ok((out, truncated))
}

pub(super) fn query_edges(
    exec: &mut QueryExecCtx<'_>,
    limit: usize,
) -> Result<(Vec<CodeGraphEdge>, bool), CodeGraphError> {
    let mut sql = String::from(
        "SELECT f.path, f.language, f.content_hash, f.size_bytes, f.oversized,
                e.target, e.resolved_path, e.kind, e.line
         FROM edges e
         INNER JOIN files f ON f.id = e.source_file_id
         WHERE (? = '%%'
                OR lower(e.target) LIKE ? ESCAPE '\\'
                OR lower(COALESCE(e.resolved_path, '')) LIKE ? ESCAPE '\\'
                OR lower(f.path) LIKE ? ESCAPE '\\')",
    );
    let mut base_params: Vec<SqlValue> = vec![
        SqlValue::Text(exec.like_pattern.to_owned()),
        SqlValue::Text(exec.like_pattern.to_owned()),
        SqlValue::Text(exec.like_pattern.to_owned()),
        SqlValue::Text(exec.like_pattern.to_owned()),
    ];
    append_scope_sql_clauses(&mut sql, &mut base_params, exec.filter);
    sql.push_str(" ORDER BY f.path ASC, e.line ASC, e.target ASC LIMIT ? OFFSET ?");

    let mut stmt = exec.conn.prepare(&sql)?;
    let mut out = Vec::with_capacity(limit.min(64));
    let mut truncated = false;
    let mut offset = 0_usize;
    let mut skip_ramp = 32_usize;

    while !truncated && exec.inspected_budget > 0 {
        check_cancelled(exec.cancel)?;
        let needed = limit.saturating_sub(out.len()).saturating_add(1);
        let desired = if offset == 0 {
            needed
        } else {
            let step = needed.max(skip_ramp);
            skip_ramp = skip_ramp.saturating_mul(2).min(QUERY_PAGE_SIZE);
            step
        };
        let page_limit = desired.min(QUERY_PAGE_SIZE).min(exec.inspected_budget);
        if page_limit == 0 {
            truncated = true;
            break;
        }
        let mut page_params = base_params.clone();
        page_params.push(SqlValue::Integer(checked_i64_from_usize(
            page_limit,
            "query.edges.page_limit",
        )?));
        page_params.push(SqlValue::Integer(checked_i64_from_usize(
            offset,
            "query.edges.offset",
        )?));

        let mut rows = stmt.query(params_from_iter(page_params.iter()))?;
        let mut fetched = 0_usize;

        while let Some(row) = rows.next()? {
            if fetched.is_multiple_of(QUERY_CANCEL_STRIDE) {
                check_cancelled(exec.cancel)?;
            }
            fetched = fetched.saturating_add(1);
            exec.inspected_budget = exec.inspected_budget.saturating_sub(1);

            let raw_path: String = row.get(0)?;
            let lang: String = row.get(1)?;
            let cached_hash: Option<String> = row.get(2)?;
            let cached_size = u64::try_from(row.get::<_, i64>(3)?).unwrap_or(0);
            let cached_oversized = row.get::<_, i64>(4)? != 0;
            if is_internal_or_unsafe_path(&raw_path)
                || !matches_filters(&raw_path, &lang, exec.filter)
            {
                continue;
            }
            let resolved: Option<String> = row.get(6)?;
            let kind_raw: String = row.get(7)?;
            let candidate = CodeGraphEdge {
                source_path: sanitize_path_display(&raw_path),
                target: sanitize_single_line(&row.get::<_, String>(5)?, 512),
                resolved_path: resolved.map(|value| sanitize_path_display(&value)),
                kind: CodeGraphEdgeKind::parse(&kind_raw),
                line: usize::try_from(row.get::<_, i64>(8)?).unwrap_or(0),
            };
            let header = CachedFileHeader {
                raw_path: &raw_path,
                language: &lang,
                content_hash: cached_hash.as_deref(),
                size_bytes: cached_size,
                oversized: cached_oversized,
            };
            if !exec
                .verifier
                .verify_edge(&header, &candidate, exec.cancel)?
            {
                continue;
            }
            if out.len() >= limit {
                truncated = true;
                break;
            }
            out.push(candidate);
        }

        if fetched < page_limit {
            break;
        }
        offset = offset.saturating_add(fetched);
        if exec.inspected_budget == 0 && !truncated {
            truncated = true;
        }
    }

    Ok((out, truncated))
}

pub(super) fn query_files(
    exec: &mut QueryExecCtx<'_>,
    limit: usize,
) -> Result<(Vec<CodeGraphFile>, bool), CodeGraphError> {
    let mut sql = String::from(
        "SELECT f.id, f.path, f.content_hash, f.size_bytes, f.mtime_secs, f.language,
                f.indexed_at, f.run_id, f.oversized, f.symbols_truncated, f.edges_truncated
         FROM files f
         WHERE (? = '%%'
                OR lower(f.path) LIKE ? ESCAPE '\\'
                OR lower(f.language) LIKE ? ESCAPE '\\')",
    );
    let mut base_params: Vec<SqlValue> = vec![
        SqlValue::Text(exec.like_pattern.to_owned()),
        SqlValue::Text(exec.like_pattern.to_owned()),
        SqlValue::Text(exec.like_pattern.to_owned()),
    ];
    append_scope_sql_clauses(&mut sql, &mut base_params, exec.filter);
    sql.push_str(" ORDER BY f.path ASC LIMIT ? OFFSET ?");

    let mut stmt = exec.conn.prepare(&sql)?;
    let mut out = Vec::with_capacity(limit.min(64));
    let mut truncated = false;
    let mut offset = 0_usize;
    let mut skip_ramp = 32_usize;

    while !truncated && exec.inspected_budget > 0 {
        check_cancelled(exec.cancel)?;
        let needed = limit.saturating_sub(out.len()).saturating_add(1);
        let desired = if offset == 0 {
            needed
        } else {
            let step = needed.max(skip_ramp);
            skip_ramp = skip_ramp.saturating_mul(2).min(QUERY_PAGE_SIZE);
            step
        };
        let page_limit = desired.min(QUERY_PAGE_SIZE).min(exec.inspected_budget);
        if page_limit == 0 {
            truncated = true;
            break;
        }
        let mut page_params = base_params.clone();
        page_params.push(SqlValue::Integer(checked_i64_from_usize(
            page_limit,
            "query.files.page_limit",
        )?));
        page_params.push(SqlValue::Integer(checked_i64_from_usize(
            offset,
            "query.files.offset",
        )?));

        let mut rows = stmt.query(params_from_iter(page_params.iter()))?;
        let mut fetched = 0_usize;

        while let Some(row) = rows.next()? {
            if fetched.is_multiple_of(QUERY_CANCEL_STRIDE) {
                check_cancelled(exec.cancel)?;
            }
            fetched = fetched.saturating_add(1);
            exec.inspected_budget = exec.inspected_budget.saturating_sub(1);

            let raw_path: String = row.get(1)?;
            let cached_hash: Option<String> = row.get(2)?;
            let cached_size = u64::try_from(row.get::<_, i64>(3)?).unwrap_or(0);
            let lang: String = row.get(5)?;
            let cached_oversized = row.get::<_, i64>(8)? != 0;
            if is_internal_or_unsafe_path(&raw_path)
                || !matches_filters(&raw_path, &lang, exec.filter)
            {
                continue;
            }
            let header = CachedFileHeader {
                raw_path: &raw_path,
                language: &lang,
                content_hash: cached_hash.as_deref(),
                size_bytes: cached_size,
                oversized: cached_oversized,
            };
            if !exec.verifier.verify_file(&header, exec.cancel)? {
                continue;
            }
            if out.len() >= limit {
                truncated = true;
                break;
            }
            out.push(map_file_row(row)?);
        }

        if fetched < page_limit {
            break;
        }
        offset = offset.saturating_add(fetched);
        if exec.inspected_budget == 0 && !truncated {
            truncated = true;
        }
    }

    Ok((out, truncated))
}

pub(super) fn append_scope_sql_clauses(
    sql: &mut String,
    params_vec: &mut Vec<SqlValue>,
    filter: &QueryFilter<'_>,
) {
    if filter.allow_subdirectories {
        if let (Some(prefix), Some(prefix_like)) = (filter.path_prefix, filter.prefix_like.as_ref())
        {
            sql.push_str(" AND (f.path = ? OR f.path LIKE ? ESCAPE '\\')");
            params_vec.push(SqlValue::Text(prefix.to_owned()));
            params_vec.push(SqlValue::Text(prefix_like.clone()));
        }
    } else if let Some(prefix) = filter.path_prefix {
        sql.push_str(" AND (f.path = ? OR f.parent_dir = ?)");
        params_vec.push(SqlValue::Text(prefix.to_owned()));
        params_vec.push(SqlValue::Text(prefix.to_owned()));
    } else {
        sql.push_str(" AND f.parent_dir = ''");
    }

    if let Some(lang) = filter.language_filter {
        sql.push_str(" AND lower(f.language) = lower(?)");
        params_vec.push(SqlValue::Text(lang.to_owned()));
    }

    if !filter.normalized_extensions.is_empty()
        && filter.normalized_extensions.len() <= MAX_SQL_EXTENSION_FILTERS
    {
        sql.push_str(" AND f.extension IN (");
        for (idx, ext) in filter.normalized_extensions.iter().enumerate() {
            if idx > 0 {
                sql.push_str(", ");
            }
            sql.push('?');
            params_vec.push(SqlValue::Text(ext.clone()));
        }
        sql.push(')');
    }
}

pub(super) fn matches_filters(raw_path: &str, lang: &str, filter: &QueryFilter<'_>) -> bool {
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

fn check_cancelled(cancel: &CancelSignal) -> Result<(), CodeGraphError> {
    if cancel.is_cancelled() {
        return Err(CodeGraphError::Cancelled);
    }
    Ok(())
}
