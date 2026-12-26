//! Confined incremental workspace indexer for [`BeadsCodeGraphStore`].

use std::{collections::BTreeSet, sync::Arc};

use oms_platform_fs_safe::{
    ConfinedRoot, EntryKind, FsSafeError, WalkConfig, WalkEntry, WalkProblemReason, glob_match,
    walk_confined_from,
};
use oms_sdk::sanitize_terminal_text;
use sha2::{Digest, Sha256};

use crate::beads::{
    code_graph::{
        BeadsCodeGraphStore, CodeGraphChangeKind, CodeGraphConfig, CodeGraphError,
        CodeGraphIndexReport, CodeGraphMode, HARD_MAX_FILES, INDEX_BATCH_SIZE, MAX_REPORT_WARNINGS,
        capability::path_matches_allowed_extensions,
        extract::{extract_symbols_and_edges, language_for_path, sanitize_path_display},
        store::{
            FileRefreshRecord, FileWriteRecord, IndexBatchUpdate, RunCompletion, checked_add_usize,
        },
    },
    repository::BEADS_DIR_NAME,
    timestamp::{format_unix_ms_iso, now_unix_ms},
};

/// Injectable UTC millisecond clock for deterministic incremental indexing tests.
pub type ClockFn = Arc<dyn Fn() -> u64 + Send + Sync>;

/// Maximum entries requested from `walk_confined_from` to bound memory on directory-heavy trees.
const MAX_WALK_ENTRY_CEILING: usize = 100_000;

/// Incremental workspace code-graph indexer backed by [`ConfinedRoot`] + [`walk_confined_from`]
/// and [`BeadsCodeGraphStore`].
#[derive(Clone)]
pub struct BeadsCodeGraphIndexer {
    store: BeadsCodeGraphStore,
    config: CodeGraphConfig,
    allowed_extensions: Vec<String>,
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

    /// Access the underlying [`BeadsCodeGraphStore`].
    pub const fn store(&self) -> &BeadsCodeGraphStore {
        &self.store
    }

    /// Access the active [`CodeGraphConfig`].
    pub const fn config(&self) -> &CodeGraphConfig {
        &self.config
    }

    /// Run a confined incremental (or forced full) code-graph indexing pass over the workspace.
    pub fn index(&self) -> Result<CodeGraphIndexReport, CodeGraphError> {
        self.config.validate()?;
        let subpath = self.config.normalized_subpath()?;
        let run_id = generate_run_id()?;
        let started_ms = (self.clock)();
        let started_unix_secs = started_ms / 1_000;
        let started_at = format_unix_ms_iso(started_ms);
        let prev_indexed_unix_secs = self
            .store
            .meta("last_indexed_unix_secs")?
            .and_then(|raw| raw.parse::<u64>().ok())
            .unwrap_or(0);

        let _abandoned = self.store.begin_run(&run_id, &started_at)?;

        let mut counters = IndexCounters::default();
        let outcome = self.execute_index_body(
            &run_id,
            subpath
                .as_ref()
                .map(oms_contracts::RelativeResourcePath::as_str),
            prev_indexed_unix_secs,
            started_unix_secs,
            &mut counters,
        );

        match outcome {
            Ok(indexed_at) => {
                self.store.harden_files()?;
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
                if let Err(abort_err) = self.store.abort_run(&abort_info) {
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
        run_id: &str,
        subpath: Option<&str>,
        prev_indexed_unix_secs: u64,
        started_unix_secs: u64,
        counters: &mut IndexCounters,
    ) -> Result<String, CodeGraphError> {
        let confined =
            ConfinedRoot::open(self.store.canonical_root()).map_err(|err| match err {
                FsSafeError::NotFound { .. } => {
                    CodeGraphError::WorkspaceNotFound(self.store.root().to_path_buf())
                }
                FsSafeError::SymlinkBlocked { path } => CodeGraphError::SymlinkRejected(format!(
                    "refusing symlinked path `{path}` during confined indexing"
                )),
                other => CodeGraphError::FsSafe(other),
            })?;

        let discovery = self.discover_files(&confined, subpath, counters)?;
        let existing_files = self.store.load_existing_file_index()?;
        let mut seen: BTreeSet<String> = BTreeSet::new();
        let max_file_bytes_u64 = u64::try_from(self.config.max_file_bytes)
            .map_err(|_| CodeGraphError::ArithmeticOverflow("max_file_bytes"))?;

        for chunk in discovery.files.chunks(INDEX_BATCH_SIZE) {
            let mut writes: Vec<FileWriteRecord> = Vec::new();
            let mut refreshes: Vec<FileRefreshRecord> = Vec::new();

            for entry in chunk {
                counters.files_scanned =
                    checked_add_usize(counters.files_scanned, 1, "files_scanned")?;
                let existing = existing_files.get(&entry.rel_path);
                let mtime_secs = entry.modified_unix_secs.unwrap_or(0);
                let is_known_oversized = entry.byte_len > max_file_bytes_u64;

                // Fast path: racy-clean mtime + size match skips reading & hashing completely.
                if !self.config.force_full {
                    if let Some(prev) = existing {
                        let mtime_racy_clean =
                            mtime_secs > 0 && mtime_secs < prev_indexed_unix_secs;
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
                            language,
                            indexed_at: format_unix_ms_iso((self.clock)()),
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
                    Err(FsSafeError::NotFound { .. }) => {
                        // Disappeared concurrently; omit from `seen` so pruning cleans it up.
                        continue;
                    }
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
                        language,
                        indexed_at: format_unix_ms_iso((self.clock)()),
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

                // Content-hash skip: mtime changed or racy, but content SHA-256 is identical.
                if !self.config.force_full {
                    if let Some(prev) = existing {
                        if !prev.oversized
                            && prev.content_hash.as_deref() == Some(digest_hex.as_str())
                        {
                            counters.files_skipped_hash = checked_add_usize(
                                counters.files_skipped_hash,
                                1,
                                "files_skipped_hash",
                            )?;
                            if prev.mtime_secs != mtime_secs || prev.size_bytes != actual_size {
                                refreshes.push(FileRefreshRecord {
                                    raw_path: entry.rel_path.clone(),
                                    size_bytes: actual_size,
                                    mtime_secs,
                                });
                            }
                            continue;
                        }
                    }
                }

                let extracted = extract_symbols_and_edges(
                    &entry.rel_path,
                    &language,
                    &bounded.bytes,
                    self.config.max_symbols_per_file,
                    self.config.max_edges_per_file,
                );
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
                    language,
                    indexed_at: format_unix_ms_iso((self.clock)()),
                    oversized: false,
                    symbols: extracted.symbols,
                    edges: extracted.edges,
                    symbols_truncated: extracted.symbols_truncated,
                    edges_truncated: extracted.edges_truncated,
                });
            }

            let heartbeat = format_unix_ms_iso((self.clock)());
            let changed_total = checked_add_usize(
                counters.files_added,
                counters.files_changed,
                "changed_total",
            )?;
            self.store.record_batch(&IndexBatchUpdate {
                run_id,
                heartbeat_at: &heartbeat,
                files_scanned: counters.files_scanned,
                files_changed: changed_total,
                files_removed: counters.files_removed,
                files_skipped_mtime: counters.files_skipped_mtime,
                files_skipped_hash: counters.files_skipped_hash,
                partial_coverage: counters.partial_coverage,
                writes: &writes,
                refreshes: &refreshes,
                removed_paths: &[],
            })?;
        }

        // Prune deleted files strictly within the walked scope when coverage is complete.
        if !counters.partial_coverage {
            let removed_paths: Vec<String> = existing_files
                .keys()
                .filter(|path| path_in_scope(path, subpath) && !seen.contains(*path))
                .cloned()
                .collect();

            for chunk in removed_paths.chunks(INDEX_BATCH_SIZE) {
                counters.files_removed =
                    checked_add_usize(counters.files_removed, chunk.len(), "files_removed")?;
                let heartbeat = format_unix_ms_iso((self.clock)());
                let changed_total = checked_add_usize(
                    counters.files_added,
                    counters.files_changed,
                    "changed_total",
                )?;
                self.store.record_batch(&IndexBatchUpdate {
                    run_id,
                    heartbeat_at: &heartbeat,
                    files_scanned: counters.files_scanned,
                    files_changed: changed_total,
                    files_removed: counters.files_removed,
                    files_skipped_mtime: counters.files_skipped_mtime,
                    files_skipped_hash: counters.files_skipped_hash,
                    partial_coverage: counters.partial_coverage,
                    writes: &[],
                    refreshes: &[],
                    removed_paths: chunk,
                })?;
            }
        }

        let finished_ms = (self.clock)();
        let finished_at = format_unix_ms_iso(finished_ms);
        let changed_total = checked_add_usize(
            counters.files_added,
            counters.files_changed,
            "changed_total",
        )?;
        self.store.finish_run(
            &RunCompletion {
                run_id,
                finished_at: &finished_at,
                files_scanned: counters.files_scanned,
                files_changed: changed_total,
                files_removed: counters.files_removed,
                files_skipped_mtime: counters.files_skipped_mtime,
                files_skipped_hash: counters.files_skipped_hash,
                partial_coverage: counters.partial_coverage,
            },
            started_unix_secs,
        )?;

        Ok(finished_at)
    }

    fn discover_files(
        &self,
        confined: &ConfinedRoot,
        subpath: Option<&str>,
        counters: &mut IndexCounters,
    ) -> Result<DiscoveryResult, CodeGraphError> {
        let has_caller_filters = self
            .config
            .include_patterns
            .iter()
            .any(|pattern| !pattern.trim().is_empty())
            || self
                .config
                .exclude_patterns
                .iter()
                .any(|pattern| !pattern.trim().is_empty());
        if has_caller_filters {
            counters.partial_coverage = true;
        }

        let mut exclude_patterns: Vec<String> = self
            .config
            .exclude_patterns
            .iter()
            .map(|pattern| pattern.trim())
            .filter(|pattern| !pattern.is_empty())
            .map(ToOwned::to_owned)
            .collect();
        for mandatory in [BEADS_DIR_NAME, ".beads/**", ".git", ".git/**"] {
            if !exclude_patterns
                .iter()
                .any(|existing| existing == mandatory)
            {
                exclude_patterns.push(mandatory.to_owned());
            }
        }

        let walk_entry_budget = self
            .config
            .max_files
            .checked_mul(4)
            .and_then(|value| value.checked_add(64))
            .unwrap_or(HARD_MAX_FILES.saturating_mul(2))
            .clamp(64, MAX_WALK_ENTRY_CEILING);

        let walk_cfg = WalkConfig {
            max_depth: self.config.max_depth,
            max_entries: walk_entry_budget,
            follow_symlinks: false,
            include_hidden: self.config.include_hidden,
            exclude_patterns,
            respect_gitignore_names: self.config.respect_gitignore,
        };

        let start_rel = subpath.unwrap_or("");
        let report =
            walk_confined_from(confined, start_rel, &walk_cfg).map_err(|err| match err {
                FsSafeError::SymlinkBlocked { path } => CodeGraphError::SymlinkRejected(format!(
                    "refusing symlinked walk root `{path}`"
                )),
                other => CodeGraphError::FsSafe(other),
            })?;

        if report.truncated {
            counters.partial_coverage = true;
        }
        for problem in &report.problems {
            match problem.reason {
                WalkProblemReason::SymlinkBlocked => {
                    counters.symlinks_skipped =
                        checked_add_usize(counters.symlinks_skipped, 1, "symlinks_skipped")?;
                    counters.push_warning(&format!(
                        "blocked symlink traversal at `{}`",
                        sanitize_path_display(&problem.rel_path)
                    ));
                }
                WalkProblemReason::PermissionDenied | WalkProblemReason::UnreadableDirectory => {
                    counters.partial_coverage = true;
                    counters.push_warning(&format!(
                        "skipped unreadable directory `{}`",
                        sanitize_path_display(&problem.rel_path)
                    ));
                }
                WalkProblemReason::GitignoreTruncated
                | WalkProblemReason::GitignoreInvalidUtf8
                | WalkProblemReason::GitignoreUnreadable
                | WalkProblemReason::GitignoreRuleLimitExceeded
                | WalkProblemReason::GitignoreInvalidRule => {}
            }
        }
        if report.omitted_problems > 0 {
            counters.partial_coverage = true;
            counters.push_warning(&format!(
                "omitted {} additional non-fatal walk problem(s)",
                report.omitted_problems
            ));
        }

        let mut files: Vec<WalkEntry> = Vec::new();
        for entry in report.entries {
            if is_beads_internal_path(&entry.rel_path) {
                continue;
            }
            match entry.file_type {
                EntryKind::Symlink => {
                    counters.symlinks_skipped =
                        checked_add_usize(counters.symlinks_skipped, 1, "symlinks_skipped")?;
                    counters.push_warning(&format!(
                        "skipped symlink `{}`",
                        sanitize_path_display(&entry.rel_path)
                    ));
                }
                EntryKind::File => {
                    if !matches_include_patterns(&entry.rel_path, &self.config.include_patterns) {
                        counters.partial_coverage = true;
                        continue;
                    }
                    if !path_matches_allowed_extensions(&entry.rel_path, &self.allowed_extensions) {
                        counters.partial_coverage = true;
                        continue;
                    }
                    files.push(entry);
                }
                EntryKind::Directory | EntryKind::Other => {}
            }
        }

        files.sort_by(|left, right| left.rel_path.cmp(&right.rel_path));
        if files.len() > self.config.max_files {
            files.truncate(self.config.max_files);
            counters.partial_coverage = true;
        }

        Ok(DiscoveryResult { files })
    }
}

struct DiscoveryResult {
    files: Vec<WalkEntry>,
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

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex::encode(digest)
}

fn is_beads_internal_path(rel_path: &str) -> bool {
    rel_path == BEADS_DIR_NAME
        || rel_path
            .strip_prefix(BEADS_DIR_NAME)
            .is_some_and(|rest| rest.starts_with('/'))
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

fn matches_include_patterns(rel_path: &str, include_patterns: &[String]) -> bool {
    let mut has_active_pattern = false;
    let basename = rel_path.rsplit('/').next().unwrap_or(rel_path);
    for raw in include_patterns {
        let pattern = raw.trim();
        if pattern.is_empty() {
            continue;
        }
        has_active_pattern = true;
        if glob_match(pattern, rel_path)
            || (!pattern.contains('/') && glob_match(pattern, basename))
        {
            return true;
        }
    }
    !has_active_pattern
}
