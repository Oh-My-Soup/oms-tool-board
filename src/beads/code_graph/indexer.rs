//! Confined, cancellable, incrementally fingerprinted workspace indexer for
//! [`BeadsCodeGraphStore`].

use std::{collections::BTreeSet, sync::Arc};

use oms_platform_fs_safe::FsSafeError;
use oms_sdk::{CancelSignal, sanitize_terminal_text};
use sha2::{Digest, Sha256};

use crate::{
    beads::{
        code_graph::{
            BeadsCodeGraphStore, CodeGraphChangeKind, CodeGraphConfig, CodeGraphError,
            CodeGraphIndexReport, CodeGraphMode, INDEX_BATCH_SIZE, MAX_REPORT_WARNINGS,
            extract::{
                extract_symbols_and_edges_cancellable, language_for_path, sanitize_path_display,
            },
            schema::{
                META_LAST_INDEXED_UNIX_SECS, compute_config_fingerprint,
                compute_extraction_fingerprint,
            },
            store::{
                FileRefreshRecord, FileWriteRecord, IndexBatchUpdate, RunBeginMeta, RunCompletion,
                RunPromotionMeta, checked_add_usize,
            },
            walk::discover_files_cancellable,
        },
        timestamp::{format_unix_ms_iso, now_unix_ms},
    },
    database::WriteBudgetMeter,
};

/// Injectable UTC millisecond clock for deterministic incremental indexing tests.
pub type ClockFn = Arc<dyn Fn() -> u64 + Send + Sync>;

/// Refresh active run heartbeats every `10s` (well below the `30s` stale-run expiry) so long
/// discovery passes and large 200-file extraction chunks never falsely expire.
const HEARTBEAT_REFRESH_INTERVAL_MS: u64 = 10_000;

/// Incremental workspace code-graph indexer backed by a held [`oms_platform_fs_safe::ConfinedRoot`]
/// handle and [`BeadsCodeGraphStore`].
#[derive(Clone)]
pub struct BeadsCodeGraphIndexer {
    store: BeadsCodeGraphStore,
    config: CodeGraphConfig,
    allowed_extensions: Vec<String>,
    max_write_bytes: Option<u64>,
    cancel: CancelSignal,
    clock: ClockFn,
}

impl std::fmt::Debug for BeadsCodeGraphIndexer {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("BeadsCodeGraphIndexer")
            .field("store", &self.store)
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl BeadsCodeGraphIndexer {
    /// Construct a validated [`BeadsCodeGraphIndexer`] for `store` and `config`.
    pub fn new(
        store: BeadsCodeGraphStore,
        config: CodeGraphConfig,
    ) -> Result<Self, CodeGraphError> {
        config.validate()?;
        Ok(Self {
            store,
            config,
            allowed_extensions: Vec::new(),
            max_write_bytes: None,
            cancel: CancelSignal::never(),
            clock: Arc::new(now_unix_ms),
        })
    }

    /// Override the wall-clock provider for deterministic tests.
    pub fn with_clock(mut self, clock: ClockFn) -> Self {
        self.clock = clock;
        self
    }

    /// Restrict indexing reads to files matching `allowed_extensions` (inherited from `FsRead`).
    pub fn with_allowed_extensions(mut self, allowed_extensions: Vec<String>) -> Self {
        self.allowed_extensions = allowed_extensions;
        self
    }

    /// Attach a cooperative [`CancelSignal`] polled during traversal, extraction, batching, and
    /// atomic promotion.
    pub fn with_cancel_signal(mut self, cancel: CancelSignal) -> Self {
        self.cancel = cancel;
        self
    }

    /// Enforce an optional total write-byte budget across SQLite pages, WAL, SHM, and `.gitignore`.
    pub const fn with_max_write_bytes(mut self, max_write_bytes: Option<u64>) -> Self {
        self.max_write_bytes = max_write_bytes;
        self
    }

    /// Access the underlying [`BeadsCodeGraphStore`].
    pub const fn store(&self) -> &BeadsCodeGraphStore {
        &self.store
    }

    /// Access the active [`CodeGraphConfig`].
    pub const fn config(&self) -> &CodeGraphConfig {
        &self.config
    }

    /// Run a confined incremental (or forced full) code-graph indexing pass over the workspace.
    ///
    /// All mutations are written into run-specific staging tables and promoted into live tables
    /// in a single atomic transaction only upon full completion; failures or cancellation abort
    /// cleanly and discard all staged rows without exposing mixed generations.
    pub fn index(&self) -> Result<CodeGraphIndexReport, CodeGraphError> {
        self.check_cancelled()?;
        self.config.validate()?;
        let subpath = self.config.normalized_subpath()?;
        let subpath_str = subpath
            .as_ref()
            .map(oms_contracts::RelativeResourcePath::as_str);
        let extraction_fingerprint = compute_extraction_fingerprint(&self.config);
        let config_fingerprint = compute_config_fingerprint(&self.config, &self.allowed_extensions);

        let run_id = generate_run_id()?;
        let started_ms = (self.clock)();
        let started_unix_secs = started_ms / 1_000;
        let started_at = format_unix_ms_iso(started_ms);
        let global_last_indexed_unix_secs = self
            .store
            .meta(META_LAST_INDEXED_UNIX_SECS)?
            .and_then(|raw| raw.parse::<u64>().ok())
            .unwrap_or(0);

        let mut budget = self.store.new_write_budget_meter(self.max_write_bytes);
        let _abandoned = self.store.begin_run(
            &RunBeginMeta {
                run_id: &run_id,
                started_at: &started_at,
                scope_subpath: subpath_str,
                extraction_fingerprint: &extraction_fingerprint,
                config_fingerprint: &config_fingerprint,
            },
            &self.cancel,
            &mut budget,
        )?;

        let mut counters = IndexCounters {
            // Non-root runs never cover the entire workspace and must never be reported globally
            // complete.
            partial_coverage: subpath_str.is_some(),
            ..IndexCounters::default()
        };
        let mut heartbeat = HeartbeatTracker::new(started_ms);

        let outcome = self.execute_index_body(
            &RunExecContext {
                run_id: &run_id,
                subpath: subpath_str,
                extraction_fingerprint: &extraction_fingerprint,
                config_fingerprint: &config_fingerprint,
                global_last_indexed_unix_secs,
                started_unix_secs,
            },
            &mut counters,
            &mut heartbeat,
            &mut budget,
        );

        match outcome {
            Ok(indexed_at) => {
                self.store.verify_confinement()?;
                Ok(CodeGraphIndexReport {
                    run_id,
                    mode: if self.config.force_full {
                        CodeGraphMode::Full
                    } else {
                        CodeGraphMode::Incremental
                    },
                    files_scanned: counters.files_scanned,
                    files_added: counters.files_added,
                    files_changed: counters.files_changed,
                    files_removed: counters.files_removed,
                    files_skipped_mtime: counters.files_skipped_mtime,
                    files_skipped_hash: counters.files_skipped_hash,
                    files_skipped_oversized: counters.files_skipped_oversized,
                    symlinks_skipped: counters.symlinks_skipped,
                    symbols_indexed: counters.symbols_indexed,
                    edges_indexed: counters.edges_indexed,
                    partial_coverage: counters.partial_coverage,
                    indexed_at: sanitize_terminal_text(&indexed_at),
                    warnings: counters.warnings,
                })
            }
            Err(error) => {
                let aborted_at = format_unix_ms_iso((self.clock)());
                let changed_total = counters.files_added.saturating_add(counters.files_changed);
                let abort_info = RunCompletion {
                    run_id: &run_id,
                    finished_at: &aborted_at,
                    files_scanned: counters.files_scanned,
                    files_changed: changed_total,
                    files_removed: counters.files_removed,
                    files_skipped_mtime: counters.files_skipped_mtime,
                    files_skipped_hash: counters.files_skipped_hash,
                    partial_coverage: counters.partial_coverage,
                };
                if let Err(abort_err) = self.store.abort_run(&abort_info, &mut budget) {
                    if matches!(
                        error,
                        CodeGraphError::Cancelled
                            | CodeGraphError::SymlinkRejected(_)
                            | CodeGraphError::WriteBudgetExceeded { .. }
                    ) {
                        return Err(error);
                    }
                    return Err(CodeGraphError::InvalidConfig(format!(
                        "{error}; additionally failed to abort run: {abort_err}"
                    )));
                }
                Err(error)
            }
        }
    }

    fn execute_index_body(
        &self,
        ctx: &RunExecContext<'_>,
        counters: &mut IndexCounters,
        heartbeat: &mut HeartbeatTracker,
        budget: &mut WriteBudgetMeter,
    ) -> Result<String, CodeGraphError> {
        self.check_cancelled()?;
        self.store.verify_confinement()?;
        // Reuse the store's pinned `ConfinedRoot` directory handle instead of re-opening by
        // ambient pathname.
        let confined = self.store.confined_root();

        let discovery = {
            let store_ref = &self.store;
            let clock_ref = &self.clock;
            let cancel_ref = &self.cancel;
            let run_id = ctx.run_id;
            let mut beat =
                || heartbeat.maybe_refresh(store_ref, run_id, clock_ref, cancel_ref, budget);
            discover_files_cancellable(
                confined,
                &self.config,
                &self.allowed_extensions,
                ctx.subpath,
                &self.cancel,
                &mut beat,
            )?
        };

        let scope_complete = discovery.scope_complete;
        if !scope_complete {
            counters.partial_coverage = true;
        }
        counters.symlinks_skipped = checked_add_usize(
            counters.symlinks_skipped,
            discovery.symlinks_skipped,
            "symlinks_skipped",
        )?;
        for warning in discovery.warnings {
            counters.push_warning(&warning);
        }

        let existing_files = self.store.load_existing_file_index()?;
        let mut seen: BTreeSet<String> = BTreeSet::new();
        let max_file_bytes_u64 = u64::try_from(self.config.max_file_bytes)
            .map_err(|_| CodeGraphError::ArithmeticOverflow("max_file_bytes"))?;

        for chunk in discovery.files.chunks(INDEX_BATCH_SIZE) {
            self.check_cancelled()?;
            let mut writes: Vec<FileWriteRecord> = Vec::new();
            let mut refreshes: Vec<FileRefreshRecord> = Vec::new();

            for entry in chunk {
                self.check_cancelled()?;
                heartbeat.maybe_refresh(
                    &self.store,
                    ctx.run_id,
                    &self.clock,
                    &self.cancel,
                    budget,
                )?;

                counters.files_scanned =
                    checked_add_usize(counters.files_scanned, 1, "files_scanned")?;
                let existing = existing_files.get(&entry.rel_path);
                let mtime_secs = entry.modified_unix_secs.unwrap_or(0);
                let is_known_oversized = entry.byte_len > max_file_bytes_u64;
                let fingerprint_matches = existing
                    .is_some_and(|prev| prev.extraction_fingerprint == ctx.extraction_fingerprint);

                // Fast path: racy-clean mtime + size + extraction fingerprint match skips reading
                // & hashing completely. Per-file `indexed_unix_secs` combined with the global
                // cutoff prevents non-root runs from masking same-second edits in untouched trees.
                if !self.config.force_full && fingerprint_matches {
                    if let Some(prev) = existing {
                        let effective_cutoff = if ctx.global_last_indexed_unix_secs == 0 {
                            0
                        } else if prev.indexed_unix_secs == 0 {
                            ctx.global_last_indexed_unix_secs
                        } else {
                            prev.indexed_unix_secs
                                .min(ctx.global_last_indexed_unix_secs)
                        };
                        let mtime_racy_clean = mtime_secs > 0 && mtime_secs < effective_cutoff;
                        if mtime_racy_clean
                            && prev.mtime_secs == mtime_secs
                            && prev.size_bytes == entry.byte_len
                            && prev.oversized == is_known_oversized
                        {
                            seen.insert(entry.rel_path.clone());
                            counters.files_skipped_mtime = checked_add_usize(
                                counters.files_skipped_mtime,
                                1,
                                "files_skipped_mtime",
                            )?;
                            continue;
                        }
                    }
                }

                let language = language_for_path(&entry.rel_path);
                if is_known_oversized {
                    seen.insert(entry.rel_path.clone());
                    counters.files_skipped_oversized = checked_add_usize(
                        counters.files_skipped_oversized,
                        1,
                        "files_skipped_oversized",
                    )?;
                    let needs_record = self.config.force_full
                        || !fingerprint_matches
                        || existing.is_none_or(|prev| {
                            !prev.oversized
                                || prev.content_hash.is_some()
                                || prev.size_bytes != entry.byte_len
                                || prev.mtime_secs != mtime_secs
                        });
                    if needs_record {
                        let change_kind = if existing.is_some() {
                            counters.files_changed =
                                checked_add_usize(counters.files_changed, 1, "files_changed")?;
                            CodeGraphChangeKind::Changed
                        } else {
                            counters.files_added =
                                checked_add_usize(counters.files_added, 1, "files_added")?;
                            CodeGraphChangeKind::Added
                        };
                        writes.push(FileWriteRecord {
                            kind: change_kind,
                            raw_path: entry.rel_path.clone(),
                            content_hash: None,
                            size_bytes: entry.byte_len,
                            mtime_secs,
                            indexed_unix_secs: ctx.started_unix_secs,
                            language,
                            indexed_at: format_unix_ms_iso((self.clock)()),
                            extraction_fingerprint: ctx.extraction_fingerprint.to_owned(),
                            oversized: true,
                            symbols: Vec::new(),
                            edges: Vec::new(),
                            symbols_truncated: false,
                            edges_truncated: false,
                        });
                    }
                    continue;
                }

                let bounded = match confined
                    .read_file_bounded(&entry.rel_path, self.config.max_file_bytes)
                {
                    Ok(read) => read,
                    Err(FsSafeError::SymlinkBlocked { .. }) => {
                        counters.symlinks_skipped =
                            checked_add_usize(counters.symlinks_skipped, 1, "symlinks_skipped")?;
                        counters.push_warning(&format!(
                            "skipped symlinked path `{}`",
                            sanitize_path_display(&entry.rel_path)
                        ));
                        continue;
                    }
                    Err(FsSafeError::NotFound { .. }) => continue,
                    Err(
                        FsSafeError::PermissionDenied { .. }
                        | FsSafeError::NotARegularFile { .. }
                        | FsSafeError::UnsupportedEntryType { .. }
                        | FsSafeError::InvalidPath { .. }
                        | FsSafeError::ReservedMetadataPath { .. },
                    ) => {
                        seen.insert(entry.rel_path.clone());
                        counters.push_warning(&format!(
                            "skipped unreadable or unsafe entry `{}`",
                            sanitize_path_display(&entry.rel_path)
                        ));
                        continue;
                    }
                    Err(err) => return Err(CodeGraphError::FsSafe(err)),
                };

                if bounded.truncated {
                    seen.insert(entry.rel_path.clone());
                    counters.files_skipped_oversized = checked_add_usize(
                        counters.files_skipped_oversized,
                        1,
                        "files_skipped_oversized",
                    )?;
                    let change_kind = if existing.is_some() {
                        counters.files_changed =
                            checked_add_usize(counters.files_changed, 1, "files_changed")?;
                        CodeGraphChangeKind::Changed
                    } else {
                        counters.files_added =
                            checked_add_usize(counters.files_added, 1, "files_added")?;
                        CodeGraphChangeKind::Added
                    };
                    writes.push(FileWriteRecord {
                        kind: change_kind,
                        raw_path: entry.rel_path.clone(),
                        content_hash: None,
                        size_bytes: bounded.total_size_bytes,
                        mtime_secs,
                        indexed_unix_secs: ctx.started_unix_secs,
                        language,
                        indexed_at: format_unix_ms_iso((self.clock)()),
                        extraction_fingerprint: ctx.extraction_fingerprint.to_owned(),
                        oversized: true,
                        symbols: Vec::new(),
                        edges: Vec::new(),
                        symbols_truncated: false,
                        edges_truncated: false,
                    });
                    continue;
                }

                seen.insert(entry.rel_path.clone());
                let digest_hex = sha256_hex(&bounded.bytes);
                let actual_size = u64::try_from(bounded.bytes.len())
                    .map_err(|_| CodeGraphError::ArithmeticOverflow("bounded.bytes.len"))?;

                // Content-hash skip: mtime changed or racy, but content SHA-256 and extraction
                // fingerprint are identical.
                if !self.config.force_full && fingerprint_matches {
                    if let Some(prev) = existing {
                        if !prev.oversized
                            && prev.content_hash.as_deref() == Some(digest_hex.as_str())
                        {
                            counters.files_skipped_hash = checked_add_usize(
                                counters.files_skipped_hash,
                                1,
                                "files_skipped_hash",
                            )?;
                            if prev.mtime_secs != mtime_secs
                                || prev.size_bytes != actual_size
                                || prev.indexed_unix_secs != ctx.started_unix_secs
                            {
                                refreshes.push(FileRefreshRecord {
                                    raw_path: entry.rel_path.clone(),
                                    size_bytes: actual_size,
                                    mtime_secs,
                                    indexed_unix_secs: ctx.started_unix_secs,
                                });
                            }
                            continue;
                        }
                    }
                }

                let extracted = extract_symbols_and_edges_cancellable(
                    &entry.rel_path,
                    &language,
                    &bounded.bytes,
                    self.config.max_symbols_per_file,
                    self.config.max_edges_per_file,
                    &self.cancel,
                )?;
                counters.symbols_indexed = checked_add_usize(
                    counters.symbols_indexed,
                    extracted.symbols.len(),
                    "symbols_indexed",
                )?;
                counters.edges_indexed = checked_add_usize(
                    counters.edges_indexed,
                    extracted.edges.len(),
                    "edges_indexed",
                )?;

                let change_kind = if existing.is_some() {
                    counters.files_changed =
                        checked_add_usize(counters.files_changed, 1, "files_changed")?;
                    CodeGraphChangeKind::Changed
                } else {
                    counters.files_added =
                        checked_add_usize(counters.files_added, 1, "files_added")?;
                    CodeGraphChangeKind::Added
                };
                writes.push(FileWriteRecord {
                    kind: change_kind,
                    raw_path: entry.rel_path.clone(),
                    content_hash: Some(digest_hex),
                    size_bytes: actual_size,
                    mtime_secs,
                    indexed_unix_secs: ctx.started_unix_secs,
                    language,
                    indexed_at: format_unix_ms_iso((self.clock)()),
                    extraction_fingerprint: ctx.extraction_fingerprint.to_owned(),
                    oversized: false,
                    symbols: extracted.symbols,
                    edges: extracted.edges,
                    symbols_truncated: extracted.symbols_truncated,
                    edges_truncated: extracted.edges_truncated,
                });
            }

            if !writes.is_empty() || !refreshes.is_empty() {
                let now_ms = (self.clock)();
                let heartbeat_iso = format_unix_ms_iso(now_ms);
                let changed_total = checked_add_usize(
                    counters.files_added,
                    counters.files_changed,
                    "changed_total",
                )?;
                self.store.stage_batch(
                    &IndexBatchUpdate {
                        run_id: ctx.run_id,
                        heartbeat_at: &heartbeat_iso,
                        files_scanned: counters.files_scanned,
                        files_changed: changed_total,
                        files_removed: counters.files_removed,
                        files_skipped_mtime: counters.files_skipped_mtime,
                        files_skipped_hash: counters.files_skipped_hash,
                        partial_coverage: counters.partial_coverage,
                        writes: &writes,
                        refreshes: &refreshes,
                        removed_paths: &[],
                    },
                    &self.cancel,
                    budget,
                )?;
                heartbeat.mark_refreshed(now_ms);
            } else {
                heartbeat.maybe_refresh(
                    &self.store,
                    ctx.run_id,
                    &self.clock,
                    &self.cancel,
                    budget,
                )?;
            }
        }

        // Prune deleted files strictly within the walked scope whenever that scope itself was
        // completely covered (even on a non-root run, pruning never touches files outside
        // `ctx.subpath`).
        if scope_complete {
            let removed_paths: Vec<String> = existing_files
                .keys()
                .filter(|path| path_in_scope(path, ctx.subpath) && !seen.contains(*path))
                .cloned()
                .collect();

            for chunk in removed_paths.chunks(INDEX_BATCH_SIZE) {
                self.check_cancelled()?;
                counters.files_removed =
                    checked_add_usize(counters.files_removed, chunk.len(), "files_removed")?;
                let now_ms = (self.clock)();
                let heartbeat_iso = format_unix_ms_iso(now_ms);
                let changed_total = checked_add_usize(
                    counters.files_added,
                    counters.files_changed,
                    "changed_total",
                )?;
                self.store.stage_batch(
                    &IndexBatchUpdate {
                        run_id: ctx.run_id,
                        heartbeat_at: &heartbeat_iso,
                        files_scanned: counters.files_scanned,
                        files_changed: changed_total,
                        files_removed: counters.files_removed,
                        files_skipped_mtime: counters.files_skipped_mtime,
                        files_skipped_hash: counters.files_skipped_hash,
                        partial_coverage: counters.partial_coverage,
                        writes: &[],
                        refreshes: &[],
                        removed_paths: chunk,
                    },
                    &self.cancel,
                    budget,
                )?;
                heartbeat.mark_refreshed(now_ms);
            }
        }

        self.check_cancelled()?;
        let finished_ms = (self.clock)();
        let finished_at = format_unix_ms_iso(finished_ms);
        let changed_total = checked_add_usize(
            counters.files_added,
            counters.files_changed,
            "changed_total",
        )?;
        self.store.promote_and_finish_run(
            &RunCompletion {
                run_id: ctx.run_id,
                finished_at: &finished_at,
                files_scanned: counters.files_scanned,
                files_changed: changed_total,
                files_removed: counters.files_removed,
                files_skipped_mtime: counters.files_skipped_mtime,
                files_skipped_hash: counters.files_skipped_hash,
                partial_coverage: counters.partial_coverage,
            },
            &RunPromotionMeta {
                started_unix_secs: ctx.started_unix_secs,
                scope_subpath: ctx.subpath,
                extraction_fingerprint: ctx.extraction_fingerprint,
                config_fingerprint: ctx.config_fingerprint,
            },
            &self.cancel,
            budget,
        )?;

        Ok(finished_at)
    }

    fn check_cancelled(&self) -> Result<(), CodeGraphError> {
        if self.cancel.is_cancelled() {
            return Err(CodeGraphError::Cancelled);
        }
        Ok(())
    }
}

struct RunExecContext<'a> {
    run_id: &'a str,
    subpath: Option<&'a str>,
    extraction_fingerprint: &'a str,
    config_fingerprint: &'a str,
    global_last_indexed_unix_secs: u64,
    started_unix_secs: u64,
}

struct HeartbeatTracker {
    last_heartbeat_ms: u64,
}

impl HeartbeatTracker {
    const fn new(started_ms: u64) -> Self {
        Self {
            last_heartbeat_ms: started_ms,
        }
    }

    const fn mark_refreshed(&mut self, now_ms: u64) {
        self.last_heartbeat_ms = now_ms;
    }

    fn maybe_refresh(
        &mut self,
        store: &BeadsCodeGraphStore,
        run_id: &str,
        clock: &ClockFn,
        cancel: &CancelSignal,
        budget: &mut WriteBudgetMeter,
    ) -> Result<(), CodeGraphError> {
        let now_ms = clock();
        if now_ms.saturating_sub(self.last_heartbeat_ms) >= HEARTBEAT_REFRESH_INTERVAL_MS {
            let iso = format_unix_ms_iso(now_ms);
            store.touch_heartbeat(run_id, &iso, cancel, budget)?;
            self.last_heartbeat_ms = now_ms;
        }
        Ok(())
    }
}

#[derive(Default)]
struct IndexCounters {
    files_scanned: usize,
    files_added: usize,
    files_changed: usize,
    files_removed: usize,
    files_skipped_mtime: usize,
    files_skipped_hash: usize,
    files_skipped_oversized: usize,
    symlinks_skipped: usize,
    symbols_indexed: usize,
    edges_indexed: usize,
    partial_coverage: bool,
    warnings: Vec<String>,
}

impl IndexCounters {
    fn push_warning(&mut self, raw: &str) {
        if self.warnings.len() < MAX_REPORT_WARNINGS {
            self.warnings.push(sanitize_terminal_text(raw));
        }
    }
}

fn generate_run_id() -> Result<String, CodeGraphError> {
    let mut bytes = [0_u8; 16];
    getrandom::fill(&mut bytes).map_err(|err| {
        CodeGraphError::Io(std::io::Error::other(format!("OS CSPRNG failed: {err}")))
    })?;
    Ok(hex::encode(bytes))
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex::encode(digest)
}

fn path_in_scope(rel_path: &str, subpath: Option<&str>) -> bool {
    match subpath {
        None | Some("") => true,
        Some(prefix) => {
            rel_path == prefix
                || rel_path
                    .strip_prefix(prefix)
                    .is_some_and(|rest| rest.starts_with('/'))
        }
    }
}
