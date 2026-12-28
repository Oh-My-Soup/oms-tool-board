//! Run-scoped staging, atomic generation promotion, and abort/stale-run cleanup for
//! [`BeadsCodeGraphStore`].

use oms_sdk::CancelSignal;
use rusqlite::{OptionalExtension, Transaction, params};

use crate::{
    beads::{
        code_graph::{
            BeadsCodeGraphStore, CodeGraphError,
            schema::{
                META_ACTIVE_GENERATION_ID, META_CONFIG_FINGERPRINT, META_EXTRACTION_FINGERPRINT,
                META_LAST_INDEX_RUN, META_LAST_INDEXED_AT, META_LAST_INDEXED_UNIX_SECS,
                META_LAST_SCOPE, META_PARTIAL_COVERAGE, normalized_extension_for_path,
                parent_dir_for_path,
            },
            store::{
                IndexBatchUpdate, RunBeginMeta, RunCompletion, RunPromotionMeta,
                checked_i64_from_u64, checked_i64_from_usize,
            },
        },
        timestamp::{format_unix_ms_iso, parse_iso_timestamp_ms},
    },
    database::WriteBudgetMeter,
};

const STALE_RUN_TIMEOUT_MS: i128 = 30_000;
const MAX_RETAINED_RUNS: usize = 64;

impl BeadsCodeGraphStore {
    pub(crate) fn begin_run(
        &self,
        meta: &RunBeginMeta<'_>,
        cancel: &CancelSignal,
        budget: &mut WriteBudgetMeter,
    ) -> Result<usize, CodeGraphError> {
        self.with_write_tx(cancel, Some(budget), |tx| {
            let abandoned = abandon_stale_runs_in_tx(tx, meta.started_at)?;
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
            cleanup_orphaned_staged_rows_in_tx(tx)?;
            tx.execute(
                "INSERT INTO index_runs (
                    id, workspace_identity, scope_subpath, extraction_fingerprint,
                    config_fingerprint, started_at, finished_at, heartbeat_at,
                    files_scanned, files_changed, files_removed,
                    files_skipped_mtime, files_skipped_hash, partial_coverage, aborted
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL, ?6, 0, 0, 0, 0, 0, 0, 0)",
                params![
                    meta.run_id,
                    self.workspace_identity(),
                    meta.scope_subpath,
                    meta.extraction_fingerprint,
                    meta.config_fingerprint,
                    meta.started_at,
                ],
            )?;
            Ok(abandoned)
        })
    }

    /// Refresh the active run's heartbeat timestamp without mutating live index tables.
    pub(crate) fn touch_heartbeat(
        &self,
        run_id: &str,
        heartbeat_at: &str,
        cancel: &CancelSignal,
        budget: &mut WriteBudgetMeter,
    ) -> Result<(), CodeGraphError> {
        self.with_write_tx(cancel, Some(budget), |tx| {
            let updated = tx.execute(
                "UPDATE index_runs
                 SET heartbeat_at = ?1
                 WHERE id = ?2 AND finished_at IS NULL AND aborted = 0",
                params![heartbeat_at, run_id],
            )?;
            if updated != 1 {
                return Err(CodeGraphError::RunNotActive {
                    run_id: run_id.to_owned(),
                });
            }
            Ok(())
        })
    }

    /// Persist a batch strictly into run-scoped staging tables (`staged_*`) without touching live
    /// `files`, `symbols`, `edges`, or `graph_changes`.
    pub(crate) fn stage_batch(
        &self,
        batch: &IndexBatchUpdate<'_>,
        cancel: &CancelSignal,
        budget: &mut WriteBudgetMeter,
    ) -> Result<(), CodeGraphError> {
        self.with_write_tx(cancel, Some(budget), |tx| {
            for (idx, write) in batch.writes.iter().enumerate() {
                if idx.is_multiple_of(32) {
                    check_cancelled(cancel)?;
                }
                let size_i64 = checked_i64_from_u64(write.size_bytes, "file.size_bytes")?;
                let mtime_i64 = checked_i64_from_u64(write.mtime_secs, "file.mtime_secs")?;
                let indexed_secs_i64 =
                    checked_i64_from_u64(write.indexed_unix_secs, "file.indexed_unix_secs")?;
                let parent_dir = parent_dir_for_path(&write.raw_path);
                let extension = normalized_extension_for_path(&write.raw_path);

                tx.execute(
                    "INSERT INTO staged_files (
                        run_id, path, parent_dir, extension, change_kind, content_hash,
                        size_bytes, mtime_secs, indexed_unix_secs, language, indexed_at,
                        extraction_fingerprint, oversized, symbols_truncated, edges_truncated
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)
                     ON CONFLICT(run_id, path) DO UPDATE SET
                        parent_dir = excluded.parent_dir,
                        extension = excluded.extension,
                        change_kind = excluded.change_kind,
                        content_hash = excluded.content_hash,
                        size_bytes = excluded.size_bytes,
                        mtime_secs = excluded.mtime_secs,
                        indexed_unix_secs = excluded.indexed_unix_secs,
                        language = excluded.language,
                        indexed_at = excluded.indexed_at,
                        extraction_fingerprint = excluded.extraction_fingerprint,
                        oversized = excluded.oversized,
                        symbols_truncated = excluded.symbols_truncated,
                        edges_truncated = excluded.edges_truncated",
                    params![
                        batch.run_id,
                        write.raw_path,
                        parent_dir,
                        extension,
                        write.kind.as_str(),
                        write.content_hash,
                        size_i64,
                        mtime_i64,
                        indexed_secs_i64,
                        write.language,
                        write.indexed_at,
                        write.extraction_fingerprint,
                        i64::from(write.oversized),
                        i64::from(write.symbols_truncated),
                        i64::from(write.edges_truncated),
                    ],
                )?;

                let staged_file_id: i64 = tx.query_row(
                    "SELECT id FROM staged_files WHERE run_id = ?1 AND path = ?2",
                    params![batch.run_id, write.raw_path],
                    |row| row.get(0),
                )?;
                tx.execute(
                    "DELETE FROM staged_symbols WHERE staged_file_id = ?1",
                    params![staged_file_id],
                )?;
                tx.execute(
                    "DELETE FROM staged_edges WHERE staged_file_id = ?1",
                    params![staged_file_id],
                )?;

                for symbol in &write.symbols {
                    let line_i64 = checked_i64_from_usize(symbol.line, "symbol.line")?;
                    tx.execute(
                        "INSERT INTO staged_symbols (
                            staged_file_id, run_id, name, kind, line, visibility, signature
                         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                        params![
                            staged_file_id,
                            batch.run_id,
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
                        "INSERT INTO staged_edges (
                            staged_file_id, run_id, target, resolved_path, kind, line
                         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                        params![
                            staged_file_id,
                            batch.run_id,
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
                    "INSERT INTO staged_changes (run_id, kind, ref_path, detail_json)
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
                let indexed_secs_i64 =
                    checked_i64_from_u64(refresh.indexed_unix_secs, "refresh.indexed_unix_secs")?;
                tx.execute(
                    "INSERT INTO staged_refreshes (
                        run_id, path, size_bytes, mtime_secs, indexed_unix_secs
                     ) VALUES (?1, ?2, ?3, ?4, ?5)
                     ON CONFLICT(run_id, path) DO UPDATE SET
                        size_bytes = excluded.size_bytes,
                        mtime_secs = excluded.mtime_secs,
                        indexed_unix_secs = excluded.indexed_unix_secs",
                    params![
                        batch.run_id,
                        refresh.raw_path,
                        size_i64,
                        mtime_i64,
                        indexed_secs_i64,
                    ],
                )?;
            }

            for removed in batch.removed_paths {
                tx.execute(
                    "INSERT OR IGNORE INTO staged_removals (run_id, path) VALUES (?1, ?2)",
                    params![batch.run_id, removed],
                )?;
                tx.execute(
                    "INSERT INTO staged_changes (run_id, kind, ref_path, detail_json)
                     VALUES (?1, 'removed', ?2, '{}')",
                    params![batch.run_id, removed],
                )?;
            }

            check_cancelled(cancel)?;
            let updated = tx.execute(
                "UPDATE index_runs
                 SET heartbeat_at = ?1,
                     files_scanned = ?2,
                     files_changed = ?3,
                     files_removed = ?4,
                     files_skipped_mtime = ?5,
                     files_skipped_hash = ?6,
                     partial_coverage = ?7
                 WHERE id = ?8 AND finished_at IS NULL AND aborted = 0",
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
            Ok(())
        })
    }

    /// Atomically promote all staged mutations for `done.run_id` into live tables and publish the
    /// completed generation in one single atomic snapshot replacement.
    pub(crate) fn promote_and_finish_run(
        &self,
        done: &RunCompletion<'_>,
        meta: &RunPromotionMeta<'_>,
        cancel: &CancelSignal,
        budget: &mut WriteBudgetMeter,
    ) -> Result<(), CodeGraphError> {
        self.with_write_tx(cancel, Some(budget), |tx| {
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
                 WHERE id = ?8 AND finished_at IS NULL AND aborted = 0",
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

            tx.execute(
                "DELETE FROM files
                 WHERE path IN (SELECT path FROM staged_removals WHERE run_id = ?1)",
                params![done.run_id],
            )?;

            tx.execute(
                "UPDATE files
                 SET size_bytes = (SELECT r.size_bytes FROM staged_refreshes r
                                   WHERE r.run_id = ?1 AND r.path = files.path),
                     mtime_secs = (SELECT r.mtime_secs FROM staged_refreshes r
                                   WHERE r.run_id = ?1 AND r.path = files.path),
                     indexed_unix_secs = (SELECT r.indexed_unix_secs FROM staged_refreshes r
                                          WHERE r.run_id = ?1 AND r.path = files.path)
                 WHERE path IN (SELECT path FROM staged_refreshes WHERE run_id = ?1)",
                params![done.run_id],
            )?;

            let staged_rows: Vec<(i64, String)> = {
                let mut stmt = tx.prepare(
                    "SELECT id, path FROM staged_files WHERE run_id = ?1 ORDER BY id ASC",
                )?;
                let rows = stmt
                    .query_map(params![done.run_id], |row| {
                        Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                rows
            };

            for (idx, (staged_id, path)) in staged_rows.iter().enumerate() {
                if idx.is_multiple_of(32) {
                    check_cancelled(cancel)?;
                }
                tx.execute(
                    "INSERT INTO files (
                        path, parent_dir, extension, content_hash, size_bytes, mtime_secs,
                        indexed_unix_secs, language, indexed_at, run_id, extraction_fingerprint,
                        oversized, symbols_truncated, edges_truncated
                     )
                     SELECT path, parent_dir, extension, content_hash, size_bytes, mtime_secs,
                            indexed_unix_secs, language, indexed_at, run_id, extraction_fingerprint,
                            oversized, symbols_truncated, edges_truncated
                     FROM staged_files
                     WHERE id = ?1
                     ON CONFLICT(path) DO UPDATE SET
                        parent_dir = excluded.parent_dir,
                        extension = excluded.extension,
                        content_hash = excluded.content_hash,
                        size_bytes = excluded.size_bytes,
                        mtime_secs = excluded.mtime_secs,
                        indexed_unix_secs = excluded.indexed_unix_secs,
                        language = excluded.language,
                        indexed_at = excluded.indexed_at,
                        run_id = excluded.run_id,
                        extraction_fingerprint = excluded.extraction_fingerprint,
                        oversized = excluded.oversized,
                        symbols_truncated = excluded.symbols_truncated,
                        edges_truncated = excluded.edges_truncated",
                    params![staged_id],
                )?;

                let live_file_id: i64 = tx.query_row(
                    "SELECT id FROM files WHERE path = ?1",
                    params![path],
                    |row| row.get(0),
                )?;
                tx.execute(
                    "DELETE FROM symbols WHERE file_id = ?1",
                    params![live_file_id],
                )?;
                tx.execute(
                    "DELETE FROM edges WHERE source_file_id = ?1",
                    params![live_file_id],
                )?;
                tx.execute(
                    "INSERT INTO symbols (file_id, name, kind, line, visibility, signature)
                     SELECT ?1, name, kind, line, visibility, signature
                     FROM staged_symbols
                     WHERE staged_file_id = ?2
                     ORDER BY id ASC",
                    params![live_file_id, staged_id],
                )?;
                tx.execute(
                    "INSERT INTO edges (source_file_id, target, resolved_path, kind, line)
                     SELECT ?1, target, resolved_path, kind, line
                     FROM staged_edges
                     WHERE staged_file_id = ?2
                     ORDER BY id ASC",
                    params![live_file_id, staged_id],
                )?;
            }

            tx.execute(
                "INSERT INTO graph_changes (run_id, kind, ref_path, detail_json)
                 SELECT run_id, kind, ref_path, detail_json
                 FROM staged_changes
                 WHERE run_id = ?1
                 ORDER BY id ASC",
                params![done.run_id],
            )?;
            delete_staged_run_in_tx(tx, done.run_id)?;

            let is_non_root = meta.scope_subpath.is_some_and(|scope| !scope.is_empty());
            let global_partial = done.partial_coverage || is_non_root;
            let partial_flag = if global_partial { "1" } else { "0" };
            let scope_value = meta.scope_subpath.unwrap_or("");
            let secs_str = meta.started_unix_secs.to_string();

            let mut meta_entries: Vec<(&str, &str)> = vec![
                (META_ACTIVE_GENERATION_ID, done.run_id),
                (META_LAST_INDEX_RUN, done.run_id),
                (META_LAST_INDEXED_AT, done.finished_at),
                (META_PARTIAL_COVERAGE, partial_flag),
                (META_EXTRACTION_FINGERPRINT, meta.extraction_fingerprint),
                (META_CONFIG_FINGERPRINT, meta.config_fingerprint),
                (META_LAST_SCOPE, scope_value),
            ];
            if !is_non_root {
                meta_entries.push((META_LAST_INDEXED_UNIX_SECS, secs_str.as_str()));
            }
            for (key, value) in meta_entries {
                tx.execute(
                    "INSERT INTO graph_meta (key, value) VALUES (?1, ?2)
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    params![key, value],
                )?;
            }

            prune_old_runs_in_tx(tx, done.run_id)?;
            check_cancelled(cancel)?;
            Ok(())
        })
    }

    /// Abort an in-flight run cleanly and discard all staged rows for `done.run_id` so live tables
    /// remain strictly on the last completed generation, while still honoring `budget`.
    pub(crate) fn abort_run(
        &self,
        done: &RunCompletion<'_>,
        budget: &mut WriteBudgetMeter,
    ) -> Result<(), CodeGraphError> {
        self.with_write_tx(&CancelSignal::never(), Some(budget), |tx| {
            delete_staged_run_in_tx(tx, done.run_id)?;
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
            Ok(())
        })
    }
}

fn delete_staged_run_in_tx(tx: &Transaction<'_>, run_id: &str) -> Result<(), CodeGraphError> {
    tx.execute(
        "DELETE FROM staged_files WHERE run_id = ?1",
        params![run_id],
    )?;
    tx.execute(
        "DELETE FROM staged_symbols WHERE run_id = ?1",
        params![run_id],
    )?;
    tx.execute(
        "DELETE FROM staged_edges WHERE run_id = ?1",
        params![run_id],
    )?;
    tx.execute(
        "DELETE FROM staged_refreshes WHERE run_id = ?1",
        params![run_id],
    )?;
    tx.execute(
        "DELETE FROM staged_removals WHERE run_id = ?1",
        params![run_id],
    )?;
    tx.execute(
        "DELETE FROM staged_changes WHERE run_id = ?1",
        params![run_id],
    )?;
    Ok(())
}

fn cleanup_orphaned_staged_rows_in_tx(tx: &Transaction<'_>) -> Result<(), CodeGraphError> {
    for table in [
        "staged_files",
        "staged_symbols",
        "staged_edges",
        "staged_refreshes",
        "staged_removals",
        "staged_changes",
    ] {
        tx.execute(
            &format!(
                "DELETE FROM {table}
                 WHERE run_id NOT IN (SELECT id FROM index_runs WHERE finished_at IS NULL)"
            ),
            [],
        )?;
    }
    Ok(())
}

fn abandon_stale_runs_in_tx(tx: &Transaction<'_>, now_iso: &str) -> Result<usize, CodeGraphError> {
    let now_ms = parse_iso_timestamp_ms(now_iso).unwrap_or(0);
    let cutoff_ms = now_ms.saturating_sub(STALE_RUN_TIMEOUT_MS).max(0);
    let cutoff_u64 = u64::try_from(cutoff_ms).unwrap_or(0);
    let cutoff_iso = format_unix_ms_iso(cutoff_u64);

    let stale_ids: Vec<String> = {
        let mut stmt = tx.prepare(
            "SELECT id FROM index_runs
             WHERE finished_at IS NULL AND heartbeat_at < ?1",
        )?;
        let ids = stmt
            .query_map(params![cutoff_iso], |row| row.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        ids
    };

    for stale_id in &stale_ids {
        delete_staged_run_in_tx(tx, stale_id)?;
    }

    let updated = tx.execute(
        "UPDATE index_runs
         SET finished_at = ?1, heartbeat_at = ?1, aborted = 1
         WHERE finished_at IS NULL AND heartbeat_at < ?2",
        params![now_iso, cutoff_iso],
    )?;
    Ok(updated)
}

fn prune_old_runs_in_tx(tx: &Transaction<'_>, active_run_id: &str) -> Result<(), CodeGraphError> {
    let retain = checked_i64_from_usize(MAX_RETAINED_RUNS, "MAX_RETAINED_RUNS")?;
    let mut stmt = tx.prepare(
        "SELECT id FROM index_runs
         WHERE finished_at IS NOT NULL AND id != ?2
         ORDER BY started_at DESC, id DESC
         LIMIT 1000 OFFSET ?1",
    )?;
    let stale_ids = stmt
        .query_map(params![retain, active_run_id], |row| {
            row.get::<_, String>(0)
        })?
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

fn check_cancelled(cancel: &CancelSignal) -> Result<(), CodeGraphError> {
    if cancel.is_cancelled() {
        return Err(CodeGraphError::Cancelled);
    }
    Ok(())
}
